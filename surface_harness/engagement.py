"""Multi-target engagements: run every target in a scope file, then merge the latest
run of each target (plus analyst output) into one report and one versioned JSON document."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from .llm_usage import ACCOUNTING_EXACT, aggregate_usage, load_usage
from .pipeline import Pipeline
from .recommend import recommend_for_engagement, recommend_for_run
from .recommend import render_markdown as render_recommendations
from .report import format_tokens, format_tools, write_all
from .scope import Scope, Target

ENGAGEMENT_SCHEMA_VERSION = "1.5"  # 1.5: LLM token usage (exact or estimated)
ANALYSIS_SCHEMA = "surface-harness/analysis"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------------------
# Running

async def _run_target(scope: Scope, t: Target, overrides: dict, sem: asyncio.Semaphore, echo) -> Path:
    async with sem:
        cfg = scope.config_for(t, **overrides)
        cfg.engagement, cfg.target_id = scope.engagement, t.id
        run_dir = Path(cfg.out_dir) / time.strftime("%Y%m%d-%H%M%S")
        prefix = f"[{t.id}]"

        def log(msg: str) -> None:
            if cfg.verbose or "[source:" not in msg:
                echo(f"{prefix} {msg}")

        pipe = Pipeline(cfg, log=log, checkpoint=lambda s: write_all(s, run_dir, cfg.expand_threshold))
        try:
            surface = await pipe.run()
        except Exception as e:  # noqa: BLE001 - one bad target must not sink the engagement
            pipe.s.meta.update(status="failed", error=f"{type(e).__name__}: {e}")
            surface = pipe.s
            echo(f"{prefix} FAILED: {e}")
        if surface.meta.get("status") == "killed":
            echo(f"{prefix} KILL-SWITCH: {surface.meta['kill_switch']['reason']}")
        write_all(surface, run_dir, cfg.expand_threshold)
        echo(f"{prefix} results: {run_dir}")
        return run_dir


async def run_engagement(scope: Scope, target_ids: list[str] | None, parallel: int, overrides: dict,
                         echo=print) -> list[Path]:
    targets = [scope.target(tid) for tid in target_ids] if target_ids else scope.targets
    if scope.run is None:
        echo(f"[engagement] new run directory: {scope.new_run()}")
    else:
        scope.snapshot()  # the scope may have been edited since the run directory was created
    sem = asyncio.Semaphore(max(1, parallel))
    return list(await asyncio.gather(*(_run_target(scope, t, overrides, sem, echo) for t in targets)))


# ---------------------------------------------------------------------------
# Merging

def latest_run(target_dir: Path) -> Path | None:
    runs = sorted((p.parent for p in (target_dir / "runs").glob("*/surface.json")), key=lambda p: p.name)
    complete = [r for r in runs if _load(r / "surface.json").get("meta", {}).get("status") == "complete"]
    return (complete or runs or [None])[-1]


def _load(p: Path) -> dict:
    try:
        return json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _validate_analysis(a: dict, tid: str) -> list[str]:
    problems = []
    if a.get("schema") != ANALYSIS_SCHEMA:
        problems.append(f"schema should be '{ANALYSIS_SCHEMA}'")
    if a.get("target_id") not in (None, tid):
        problems.append(f"target_id '{a.get('target_id')}' does not match '{tid}'")
    for i, f in enumerate(a.get("findings", [])):
        for k in ("severity", "status", "title"):
            if k not in f:
                problems.append(f"findings[{i}] missing '{k}'")
    recs = a.get("tool_recommendations", [])
    if not isinstance(recs, list):
        problems.append("tool_recommendations should be a list")
    else:
        for i, r in enumerate(recs):
            if not isinstance(r, dict) or not r.get("tool") or not r.get("reason"):
                problems.append(f"tool_recommendations[{i}] needs 'tool' and 'reason'")
    for i, d in enumerate(a.get("scope_decisions", [])):
        if d.get("decision") not in ("in-scope", "out-of-scope", "needs-client-confirmation"):
            problems.append(f"scope_decisions[{i}] has invalid decision '{d.get('decision')}'")
    return problems


def _aggregate_usage(targets: list[dict], model: str) -> dict:
    """Model from the scope, plus the API tokens and tools each target run actually used."""
    tokens = sorted({name for t in targets for name in ((t.get("meta") or {}).get("tokens_used") or [])})
    agg: dict[tuple[str, str], dict] = {}
    for t in targets:
        for c in (t.get("meta") or {}).get("tools_called") or []:
            key = (c.get("tool") or "", c.get("backend") or "")
            row = agg.setdefault(key, {"tool": key[0], "backend": key[1], "calls": 0, "ok": 0})
            row["calls"] += int(c.get("calls") or 0)
            row["ok"] += int(c.get("ok") or 0)
    return {"model": model, "tokens_used": tokens, "tools_called": [agg[k] for k in sorted(agg)]}


def _summary(run: dict) -> dict[str, Any]:
    thr = (run.get("meta", {}).get("config") or {}).get("threshold", 0.7)
    domains = run.get("domains", {})
    hosts = run.get("hosts", {})
    sev: dict[str, int] = defaultdict(int)
    for f in run.get("findings", []):
        sev[f["severity"]] += 1
    return {
        "in_scope_domains": sum(1 for d in domains.values() if d["confidence"] >= thr),
        "candidate_domains": sum(1 for d in domains.values() if 0.3 <= d["confidence"] < thr),
        "hosts": len(hosts),
        "live_hosts": sum(1 for h in hosts.values() if h.get("resolved") and not h.get("wildcard")),
        "web_services": sum(1 for h in hosts.values() for s in h.get("http", []) if s.get("status")),
        "ips": len(run.get("ips", {})),
        "findings": dict(sev),
        "legal_entities": len(run.get("companies", [])),
    }


def merge(scope: Scope) -> dict:
    root = scope.out_root
    targets_out = []
    ip_targets: dict[str, set[str]] = defaultdict(set)
    asn_targets: dict[str, set[str]] = defaultdict(set)
    asn_names: dict[str, str] = {}
    domain_targets: dict[str, set[str]] = defaultdict(set)

    for t in scope.targets:
        tdir = scope.target_dir(t.id)
        run_dir = latest_run(tdir)
        entry: dict[str, Any] = {"id": t.id, "name": t.name, "domains": t.domains, "org": t.org,
                                 "notes": t.notes, "status": "missing", "run_dir": None,
                                 "meta": None, "summary": None, "analysis": None,
                                 "analysis_warnings": [], "recommendations": [], "surface": None}
        if run_dir:
            run = _load(run_dir / "surface.json")
            run.pop("log", None)
            meta = run.get("meta", {})
            entry.update(status=meta.get("status", "unknown"), run_dir=str(run_dir.relative_to(root)),
                         meta=meta, summary=_summary(run), surface=run,
                         recommendations=recommend_for_run(run, scope.active_allowed))
            thr = (meta.get("config") or {}).get("threshold", 0.7)
            for ip, info in run.get("ips", {}).items():
                ip_targets[ip].add(t.id)
                if info.get("asn"):
                    asn_targets[info["asn"]].add(t.id)
                    asn_names[info["asn"]] = info.get("as_name") or ""
            for name, d in run.get("domains", {}).items():
                if d["confidence"] >= thr:
                    domain_targets[name].add(t.id)
        a_path = tdir / "analysis.json"
        if a_path.exists():
            a = _load(a_path)
            entry["analysis"] = a or None
            entry["analysis_warnings"] = _validate_analysis(a, t.id) if a else ["analysis.json is not valid JSON"]
        targets_out.append(entry)

    llm_usage = load_usage(scope.out_root)
    multi = lambda m: {k: sorted(v) for k, v in sorted(m.items()) if len(v) > 1}  # noqa: E731
    usage = _aggregate_usage(targets_out, scope.model)
    if llm_usage is not None:
        usage["llm_tokens"] = aggregate_usage(llm_usage)
    doc = {
        "schema": "surface-harness/engagement",
        "schema_version": ENGAGEMENT_SCHEMA_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "run": scope.run,  # dated run directory this document describes (None = legacy layout)
        "engagement": {"id": scope.engagement, "client": scope.client, "model": scope.model,
                       "authorization": scope.authorization, "defaults": scope.defaults,
                       "exclude": scope.exclude},
        "usage": usage,
        "summary_md": (root / "summary.md").read_text() if (root / "summary.md").exists() else None,
        "targets": targets_out,
        # What else is needed for a holistic picture: harness coverage gaps + complementary tools,
        # aggregated across targets (including analysts' analysis.json tool_recommendations).
        "tool_recommendations": recommend_for_engagement(targets_out, scope.active_allowed),
        "cross_target": {
            # Overlaps matter when targets are related companies (subsidiaries, shared IT).
            # Shared CDN/cloud IPs are expected; review before drawing conclusions.
            "shared_domains": multi(domain_targets),
            "shared_ips": multi(ip_targets),
            "shared_asns": {k: {"name": asn_names.get(k, ""), "targets": v}
                            for k, v in multi(asn_targets).items()},
        },
    }
    return doc


# ---------------------------------------------------------------------------
# Consolidated report

def _demote(md: str, levels: int = 1) -> str:
    out = []
    in_code = False
    for line in md.splitlines():
        if line.startswith("```"):
            in_code = not in_code
        if not in_code and re.match(r"^#{1,5} ", line):
            line = "#" * levels + line
        out.append(line)
    return "\n".join(out)


def _esc(s: Any) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def render_report(doc: dict, root: Path) -> str:
    e = doc["engagement"]
    auth = e.get("authorization") or {}
    L: list[str] = []
    w = L.append
    w(f"# Attack surface assessment: {e['client']}\n")
    w("| | |\n|---|---|")
    w(f"| Engagement | `{e['id']}` |")
    usage = doc.get("usage") or {}
    model = usage.get("model") or e.get("model") or ""
    w(f"| Model | `{_esc(model) or 'not recorded'}` |")
    llm_tokens = usage.get("llm_tokens")
    if llm_tokens:
        label = "exact" if llm_tokens.get("accounting") == ACCOUNTING_EXACT else "estimated"
        w(f"| LLM tokens | {llm_tokens['input']:,} input + {llm_tokens['output']:,} output = "
          f"{llm_tokens['total']:,} total ({label}) |")
    w(f"| Tokens used | {format_tokens(usage.get('tokens_used'))} |")
    w(f"| Tools called | {format_tools(usage.get('tools_called'))} |")
    if doc.get("run"):
        w(f"| Run | `{doc['run']}` |")
    w(f"| Authorization | {_esc(auth.get('reference'))} |")
    if auth.get("window"):
        w(f"| Testing window | {_esc(auth.get('window'))} |")
    w(f"| Active testing permitted | {'yes' if auth.get('active_testing') else 'no'} |")
    w(f"| Targets | {len(doc['targets'])} |")
    w(f"| Generated | {doc['generated_at']} |\n")

    if doc.get("summary_md"):
        w("## Executive summary\n")
        w(_demote(doc["summary_md"].replace("# Executive summary", "").strip(), 1))
        w("")

    for t in doc["targets"]:
        kill = (t["meta"] or {}).get("kill_switch")
        if kill:
            w(f"> **KILL-SWITCH: target `{t['id']}` was stopped.** {_esc(kill.get('reason'))}. "
              "Its results are partial.\n")

    w("## Targets overview\n")
    w("| Target | Status | Run | In-scope domains | Review | Live hosts | Web | IPs | Findings | Analysis |")
    w("|---|---|---|---|---|---|---|---|---|---|")
    for t in doc["targets"]:
        s = t["summary"] or {}
        f = s.get("findings", {})
        fs = ", ".join(f"{k}: {f[k]}" for k in sorted(f, key=lambda k: SEV_ORDER.get(k, 9))) or "0"
        started = (t["meta"] or {}).get("started_at", "")[:16]
        an = "yes" if t["analysis"] else "-"
        if t["analysis_warnings"]:
            an += f" ({len(t['analysis_warnings'])} warnings)"
        w(f"| **{_esc(t['name'])}** (`{t['id']}`) | {t['status']} | {started} | {s.get('in_scope_domains', '-')} | "
          f"{s.get('candidate_domains', '-')} | {s.get('live_hosts', '-')} | {s.get('web_services', '-')} | "
          f"{s.get('ips', '-')} | {fs} | {an} |")
    w("")

    # Unified findings table: analyst-validated findings first, then raw harness findings.
    rows = []
    for t in doc["targets"]:
        for f in (t["analysis"] or {}).get("findings", []):
            rows.append((SEV_ORDER.get(f.get("severity"), 9), t["id"], f.get("severity"), f.get("status"),
                         f.get("title"), f.get("ref") or f.get("asset") or "", "analyst"))
        for f in (t["surface"] or {}).get("findings", []):
            rows.append((SEV_ORDER.get(f["severity"], 9), t["id"], f["severity"], "unverified",
                         f"{f['kind']}: {f['detail']}", f["target"], "harness"))
    w("## All findings\n")
    if rows:
        w("| Severity | Target | Status | Finding | Asset | Source |\n|---|---|---|---|---|---|")
        for _, tid, sev, status, title, asset, src in sorted(rows, key=lambda r: (r[0], r[1])):
            w(f"| {sev} | `{tid}` | {status} | {_esc(title)} | `{_esc(asset)}` | {src} |")
    else:
        w("_None._")
    w("")

    ct = doc["cross_target"]
    if any(ct.values()):
        w("## Cross-target overlap\n")
        w("Assets shared between targets: expected for subsidiaries or shared IT, but worth confirming. "
          "Shared CDN/cloud ranges are usually meaningless.\n")
        for d, ts in ct["shared_domains"].items():
            w(f"- domain **{d}**: {', '.join(ts)}")
        for asn, v in list(ct["shared_asns"].items())[:30]:
            w(f"- AS{asn} {_esc(v['name'])}: {', '.join(v['targets'])}")
        if ct["shared_ips"]:
            w(f"- {len(ct['shared_ips'])} shared IPs (see engagement.json → cross_target.shared_ips)")
        w("")

    if doc.get("tool_recommendations"):
        w(render_recommendations(doc["tool_recommendations"], "##", engagement=True))

    for t in doc["targets"]:
        w(f"---\n\n## Target: {t['name']} (`{t['id']}`)\n")
        w(f"Seeds: {', '.join(t['domains'])}" + (f" · Org: {', '.join(t['org'])}" if t["org"] else ""))
        if t["notes"]:
            w(f"\n> {t['notes']}")
        w("")
        if t["analysis_warnings"]:
            w("> ⚠️ analysis.json problems: " + "; ".join(t["analysis_warnings"]) + "\n")
        a_md = root / "targets" / t["id"] / "analysis.md"
        if a_md.exists():
            w("### Analyst notes\n")
            w(_demote(re.sub(r"^# .*\n", "", a_md.read_text(), count=1), 2))
            w("")
        a = t["analysis"] or {}
        if a.get("scope_decisions"):
            w("### Scope decisions\n")
            w("| Domain | Decision | Rationale |\n|---|---|---|")
            for d in a["scope_decisions"]:
                w(f"| {d.get('domain')} | {d.get('decision')} | {_esc(d.get('rationale'))} |")
            w("")
        if t["run_dir"]:
            run_md = root / t["run_dir"] / "report.md"
            if run_md.exists():
                body = re.sub(r"^# .*\n", "", run_md.read_text(), count=1)
                # Tool recommendations are consolidated above; don't repeat them per target.
                body = body.split("\n## Recommended tools for a complete picture")[0]
                w(_demote(body, 1))
        else:
            w("_No harness run found for this target._")
        w("")
    return "\n".join(L)


def write_merged(scope: Scope) -> dict:
    from .graph import write_graph
    from .html_report import render_html

    doc = merge(scope)
    root = scope.out_root
    root.mkdir(parents=True, exist_ok=True)
    (root / "engagement.json").write_text(json.dumps(doc, indent=2, default=str))
    (root / "report.md").write_text(render_report(doc, root))
    (root / "report.html").write_text(render_html(doc))
    write_graph(doc, root)
    return doc


ANALYSIS_TEMPLATE = {
    "schema": ANALYSIS_SCHEMA,
    "schema_version": "1.0",
    "target_id": "<target id>",
    "run_dir": "<targets/<id>/runs/<timestamp>, relative to the engagement run directory>",
    "summary": "2-4 sentence overview of this company's external attack surface.",
    "scope_decisions": [
        {"domain": "example-cdn.com", "decision": "needs-client-confirmation",
         "rationale": "Shares TLS certs with example.com but registrant is redacted."}
    ],
    "findings": [
        {"ref": "takeover-candidate:old.example.com", "asset": "old.example.com", "severity": "high",
         "status": "confirmed", "title": "Dangling CNAME to unclaimed Azure App Service",
         "evidence": "dig CNAME old.example.com -> example-old.azurewebsites.net (NXDOMAIN)",
         "recommendation": "Remove the DNS record or reclaim the resource."}
    ],
    "tool_recommendations": [
        {"tool": "nuclei", "priority": "medium",
         "reason": "Jenkins and Grafana exposed; known-CVE templates would confirm versions.",
         "needs": "written authorization for vulnerability scanning"}
    ],
    "notes": ["Anything a human reviewer should know."],
}

