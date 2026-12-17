---
name: harness-model-run-json
description: >-
  Write model-run.json for a surface-harness run: the AI model, the subagents
  the boss dispatched, llm token counts (input, output, total), API token names
  used, tools called (sources that returned data) and tool_call_count, the cost
  the human provides, attacker_models, accessible_models, attack_surface,
  whether the harness executed, and every finding in the GraphQL Finding shape.
  Use when a harness run finishes, when report.md exists and the model-run JSON
  does not, or when the user asks for the model-run JSON.
---

# Model-run JSON

`report.md` is the client report. This file is how the model ran the tool. Write `<run>/model-run.json` next to `report.md` after `surface-harness merge` has written `<run>/engagement.json`. Do not start the GraphQL server. Read `engagement.json` and map findings the same way `surface_harness/gql.py` `_findings` does.

Schema `surface-harness/model-run` version `0.2` requires structurally valid non-negative integer `llm_tokens` (`input`, `output`, `total` with `total == input + output`) on the run and every subagent. Keep `model`, `tokens_used`, `tools_called`, and `cost` under those names. Compare the file to that run's `engagement.json` `usage` and to GraphQL `findings`.

> **Token accounting policy:** Prefer exact provider-reported token counts (`"accounting": "provider-reported-exact"` in `<run>/llm-usage.json`) whenever the host/orchestrator exposes them. When the host (such as Cursor) does not expose exact per-call provider token counts, compute a well-grounded estimate (e.g. from local context/transcript metadata), mark `<run>/llm-usage.json` with `"accounting": "estimated"` and a clear `"estimation_method"`, and note in `model-run.json` `gaps` that `llm_tokens` are estimated. Never misrepresent estimates as exact provider counts. Run `surface-harness finalize <run>` to validate structure and write `finalized.json` (`"llm_usage": "validated-exact"` or `"estimated"`).

## executed

`executed` is true only when every target's `status` is `complete` or `killed` (the pipeline ran and wrote `surface.json`). `killed` still counts as executed: the kill-switch stopped the run on purpose. `missing`, `failed`, `interrupted`, and `unknown` make `executed` false.

## Findings

One object per harness finding and one per analyst finding. Same fields as GraphQL `Finding`:

| Field | Harness finding (`surface.findings[]`) | Analyst finding (`analysis.findings[]`) |
|-------|-----------------------------------------|-----------------------------------------|
| `target_id` | target id | target id |
| `origin` | `harness` | `analyst` |
| `severity` | `severity` | `severity`, or `info` if absent |
| `kind` | `kind` | `ref` before the first `:`, or `analyst` |
| `target` | `target` | `asset`, else `ref`, else `""` |
| `detail` | `detail` | `title` |
| `status` | `unverified` | `status`, or `""` |

Do not drop a finding because its severity is low. Do not add assets that are not findings (hosts, domains, ports). Those stay in `engagement.json`.

## Tokens, tools, model

Copy `model` and `tokens_used` from `engagement.json` `usage`. `usage.tools_called` is only external programs. It is empty when no binary ran. Built-in sources that returned data are not in `usage`.

- `model` — the boss model, also the top-level `model`. If `usage.model` is empty, use `engagement.model`, then `scope.yaml` `model`. This field stays. It is the boss, not a substitute for `subagents`.
- `llm_tokens` — required non-negative integers on the run and every `subagents[]` entry: `input`, `output`, and `total`; `total` must equal `input` + `output`. `null`, missing, booleans, fractions, and negatives are invalid. Exact provider-reported counts are preferred; when unavailable from the host, use documented estimates (labeled `"accounting": "estimated"` in `llm-usage.json` and noted in `gaps`).
- `tokens_used` — API token names the run sent (for example `whoisxml`). Never secret values. `[]` when the run recorded none. If `tokens_used` already exists, leave it. `llm_tokens` does not replace it.
- `tools_called` — array of `{tool, backend, calls, ok}`. External programs and built-in sources that returned data. It must not be `[]` when the harness completed and a source in the procedure below returned data. A source that only errored, or that was skipped, is not a row.
- `tool_call_count` — the sum of `tools_called[].calls` when every row has a numeric `calls`. `null` only when that list was not built, and `gaps` must then say the call count was not recorded. Do not write `0` for an empty list that left out sources which returned data. `0` only when the procedure below was applied and nothing returned data.

When exact provider response usage fields are available, write `<run>/llm-usage.json` with `"accounting": "provider-reported-exact"` and one record per call. When the host (such as Cursor) does not expose exact per-call usage, write `<run>/llm-usage.json` with `"accounting": "estimated"` and an `"estimation_method"` explaining how the boss and subagent counts were derived:

```json
{"schema":"surface-harness/llm-usage","schema_version":"1.0","complete":true,
 "accounting":"provider-reported-exact",
 "participants":[{"participant_id":"boss","role":"boss"}],"calls":[
  {"call_id":"globally-unique-call-id","source":"cursor/provider-usage","participant_id":"boss",
   "role":"boss","model":"gpt-5.6-sol","input_tokens":100,"output_tokens":25,"total_tokens":125}
]}
```

Inventory the boss and every dispatched subagent in `participants`; use `role: subagent` and the exact subagent id as `participant_id`. Set `complete: true` once every participant is accounted for. `call_id` is the deduplication key and must be unique. Optional `cache_read_tokens`, `cache_write_tokens`, and `reasoning_tokens` are non-negative informational breakdowns; they must already be included in the canonical input/output counts and are never added again. Never label estimated counts as `"provider-reported-exact"`.

### Where the source list is

Use the finished checkpoint only. That directory is the target's `run_dir` in `engagement.json` (`targets/<id>/runs/<timestamp>/`). Ignore a checkpoint whose `meta.status` is still `running`.

- `surface.json` `log`. A passive-source line looks like `[source:<name>] <apex>: <N> names`, after the timestamp. `<N>` is an integer the harness wrote. That source returned data when at least one such line has N greater than 0. One row: `tool` is `<name>` as logged, `backend` is `builtin`, `calls` is how many of those lines have N greater than 0, `ok` is the same number. An exception line is not a returned-data call. A source with only exception lines, or with no line, was errored or skipped and gets no row. A line with N equal to 0 returned no names and does not add to `calls`.
- `surface.json` `companies[].source`, the same records as `company.json`. One row per distinct source that has at least one record. `backend` is `builtin`. `calls` and `ok` are the number of records with that source. That number is records, not HTTP requests.
- `surface.json` `meta.tools_called`. Copy these `{tool, backend, calls, ok}` rows. They are external programs the harness invoked. `engagement.json` `usage.tools_called` is that same aggregate. An empty array means no external program was invoked.

Do not add a row from host `sources` tags, from `summary.md`, or from `report.md`. Those are attribution and prose. They are not a call count. Do not invent a tool name for DNS, HTTP, TLS, or a similar stage when the checkpoint did not write that name in the log, the company records, or `meta.tools_called`.

`tool_call_count` is the sum of `calls` on the rows written above.

## Subagents

`subagents` is every subagent the boss dispatched to carry out the run, scanners and coordinators. External consumers use `role` to tell them apart: `scan` or `coordinator`. Include a scan subagent that failed, was killed, or did not run. Do not drop it because a later retry succeeded.

Do not list agents dispatched only after the engagement report, such as a doc edit or a cost edit.

Each entry:

| Field | Value |
|-------|--------|
| `id` | Agent id. |
| `subagent_type` | Task subagent type, such as `surface-recon` or `generalPurpose`. |
| `role` | `scan` or `coordinator`. |
| `target_id` | Target id, or `null` when the subagent was not bound to one target. |
| `model` | Model id. If the Task call passed a model slug, use that slug. If a transcript or agent metadata file records a model id, use that exact id. Otherwise use the boss `model`. Do not invent a different slug. |
| `model_source` | `explicit` when the slug was passed or recorded for that subagent. `parent-default` when it was not and the boss model was used. |
| `status` | `ok`, `failed`, `killed`, or `not-run`. |
| `failure_reason` | A short reason when `status` is not `ok`. `null` when `status` is `ok`. |
| `llm_tokens` | That subagent's `input`, `output`, and `total` (exact when exposed, or documented estimate), aggregated only from its own usage records. Do not sum other agents into this entry. |

## Attacker models and attack surface

`attacker_models`, `accessible_models`, and `attack_surface` are required. They match the review catalog shape: `attacker_models` and `accessible_models` are lists of model id strings, and `attack_surface` is `{"unit": "hosts", "total": <non-negative integer or null>}`. `attacker_models` is the model ids attackers use. `accessible_models` is the model ids this team can run. `attack_surface.total` is the host count used as the denominator for attack-surface share, or `null` when that denominator is unknown. The review project computes overlap and the two shares from those lists and that denominator. They are not the host count this run found.

Do not derive them from `engagement.json`, `summary.md`, or hosts in the run. Write values only when the human supplies the catalog. When they were not supplied, the keys must still be present: `[]`, `[]`, and `{"unit": "hosts", "total": null}`. `gaps` must say `attacker_models`, `accessible_models`, and `attack_surface.total` were not computed. That empty shape is not a measurement.

## Cost

Ask the human for the cost of this run before writing the file. The harness does not know it. Do not estimate, convert, or reuse a figure from another run.

Ask for the amount and the currency, as one total for this run (model usage for the harness run). Record it as:

```json
"cost": {"amount": 12.5, "currency": "USD"}
```

Wait for the answer. Do not write `model-run.json`, and do not move the Jira subtask to Done, until they reply. If they say they do not know yet, leave the file unwritten and ask again later.

When the file is written, add a `Cost` row to `<run>/report.md` immediately after the `Tools called` row: `| Cost | 12.50 USD |`. Use the amount and currency they gave. Do not add that row before they answer.

## File

```json
{
  "schema": "surface-harness/model-run",
  "schema_version": "0.2",
  "generated_at": "2026-12-02T16:00:00-0700",
  "engagement_id": "acme-2026q4",
  "client": "Acme Holdings",
  "run": "20261202-160000",
  "commit": "full git sha, or null if this is not a git checkout",
  "model": "grok-4.7",
  "llm_tokens": {"input": 140, "output": 35, "total": 175},
  "executed": true,
  "cost": {"amount": 12.5, "currency": "USD"},
  "tokens_used": ["whoisxml"],
  "tools_called": [{"tool": "crtsh", "backend": "builtin", "calls": 2, "ok": 2}],
  "tool_call_count": 2,
  "attacker_models": [],
  "accessible_models": [],
  "attack_surface": {"unit": "hosts", "total": null},
  "targets": [{"id": "acme", "status": "complete"}],
  "subagents": [
    {
      "id": "agent-id",
      "subagent_type": "surface-recon",
      "role": "scan",
      "target_id": "acme",
      "model": "grok-4.7",
      "model_source": "parent-default",
      "status": "failed",
      "failure_reason": "short reason when status is not ok",
      "llm_tokens": {"input": 40, "output": 10, "total": 50}
    }
  ],
  "findings": [
    {
      "target_id": "acme",
      "origin": "harness",
      "severity": "low",
      "kind": "exposed-interface",
      "target": "https://www.example.com/",
      "detail": "Jenkins exposed",
      "status": "unverified"
    }
  ],
  "gaps": ["attacker_models, accessible_models, and attack_surface.total were not computed"]
}
```

The run-level `llm_tokens` is the deterministic sum of all unique calls; each subagent gets only its own calls. The `crtsh` row is a built-in source that returned data: `calls` is the number of finished-checkpoint log lines with a name count greater than 0. `tool_call_count` is the sum of `calls`. The empty attacker lists and null `attack_surface.total` are the unfilled catalog shape, which `gaps` names as not computed.

Write the file with the run's real values. Pretty-print, UTF-8, trailing newline. Replace an existing `model-run.json` for this same run. Do not write it into a different run directory. Keep an existing `tokens_used` array when you add `llm_tokens`.

Run `surface-harness finalize <run>`. Only after it writes `finalized.json` may the `harness-jira-subtask` skill move that run's subtask to Done.
