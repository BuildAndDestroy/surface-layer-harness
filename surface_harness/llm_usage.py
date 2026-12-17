"""LLM token accounting for orchestrated harness runs.

The harness does not invoke an LLM itself.  The boss/orchestrator can export
per-call or per-participant records into ``llm-usage.json`` using either exact
provider-reported counts (``accounting: "provider-reported-exact"``) or clearly
labeled estimates (``accounting: "estimated"``) when the host orchestrator does
not expose exact provider token counts.

This module validates structural integrity (non-negative integers, exact sums,
no duplicate ``call_id`` values) and aggregates records without misrepresenting
estimates as exact provider counts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

USAGE_SCHEMA = "surface-harness/llm-usage"
USAGE_SCHEMA_VERSION = "1.0"
REQUIREMENT_FILE = "llm-usage-required.json"
USAGE_FILE = "llm-usage.json"

ACCOUNTING_EXACT = "provider-reported-exact"
ACCOUNTING_ESTIMATED = "estimated"
VALID_ACCOUNTING = frozenset({ACCOUNTING_EXACT, ACCOUNTING_ESTIMATED})


class LlmUsageError(ValueError):
    """LLM usage data violates the accounting contract."""


def requirement() -> dict[str, str]:
    return {
        "schema": "surface-harness/llm-usage-requirement",
        "schema_version": "1.0",
        "usage_file": USAGE_FILE,
        "accounting": ACCOUNTING_EXACT,
    }


def _integer(value: Any, field: str, source: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise LlmUsageError(f"{source}: {field} must be an exact non-negative integer")
    if value < 0:
        raise LlmUsageError(f"{source}: {field} must be non-negative")
    return value


def _validate_token_triple(obj: Any, prefix: str, source: str) -> dict[str, int]:
    if not isinstance(obj, dict):
        raise LlmUsageError(f"{source}: {prefix} is required")
    inp = _integer(obj.get("input"), f"{prefix}.input", source)
    out = _integer(obj.get("output"), f"{prefix}.output", source)
    tot = _integer(obj.get("total"), f"{prefix}.total", source)
    if tot != inp + out:
        raise LlmUsageError(
            f"{source}: {prefix}.total ({tot}) must equal {prefix}.input + {prefix}.output ({inp + out})"
        )
    return {"input": inp, "output": out, "total": tot}


def validate_usage(doc: Any, source: str = USAGE_FILE) -> dict:
    if not isinstance(doc, dict):
        raise LlmUsageError(f"{source}: expected a JSON object")
    if doc.get("schema") != USAGE_SCHEMA or doc.get("schema_version") != USAGE_SCHEMA_VERSION:
        raise LlmUsageError(
            f"{source}: schema must be {USAGE_SCHEMA!r} version {USAGE_SCHEMA_VERSION!r}"
        )
    if doc.get("complete") is not True:
        raise LlmUsageError(f"{source}: complete must be true only after all run participants were exported")

    accounting = doc.get("accounting", ACCOUNTING_EXACT)
    if accounting not in VALID_ACCOUNTING:
        raise LlmUsageError(
            f"{source}: accounting must be one of {sorted(VALID_ACCOUNTING)}, got {accounting!r}"
        )
    for meta_field in ("estimation_method", "method", "notes"):
        if (
            meta_field in doc
            and doc[meta_field] is not None
            and (not isinstance(doc[meta_field], str) or not doc[meta_field].strip())
        ):
            raise LlmUsageError(f"{source}: {meta_field} must be a non-empty string when present")

    participants = doc.get("participants")
    if not isinstance(participants, list) or not participants:
        raise LlmUsageError(f"{source}: participants must inventory the boss and every subagent")
    participant_roles: dict[str, str] = {}
    for index, participant in enumerate(participants):
        where = f"{source}: participants[{index}]"
        if not isinstance(participant, dict):
            raise LlmUsageError(f"{where} must be an object")
        participant_id = participant.get("participant_id")
        if not isinstance(participant_id, str) or not participant_id.strip():
            raise LlmUsageError(f"{where}.participant_id is required")
        if participant_id in participant_roles:
            raise LlmUsageError(f"{where}.participant_id {participant_id!r} is duplicated")
        role = participant.get("role")
        if role not in {"boss", "subagent", "attacker"}:
            raise LlmUsageError(f"{where}.role must be boss, subagent, or attacker")
        participant_roles[participant_id] = role
    if "boss" not in participant_roles.values():
        raise LlmUsageError(f"{source}: participants must include the boss")

    calls = doc.get("calls")
    if not isinstance(calls, list) or not calls:
        raise LlmUsageError(f"{source}: calls must contain at least one usage record")

    seen: set[str] = set()
    for index, call in enumerate(calls):
        where = f"{source}: calls[{index}]"
        if not isinstance(call, dict):
            raise LlmUsageError(f"{where} must be an object")
        call_id = call.get("call_id")
        if not isinstance(call_id, str) or not call_id.strip():
            raise LlmUsageError(f"{where}.call_id must identify the usage record")
        if call_id in seen:
            raise LlmUsageError(f"{where}.call_id {call_id!r} is duplicated (would double count usage)")
        seen.add(call_id)
        for field in ("source", "model", "participant_id"):
            if not isinstance(call.get(field), str) or not call[field].strip():
                raise LlmUsageError(f"{where}.{field} is required for provenance")
        if call.get("role") not in {"boss", "subagent", "attacker"}:
            raise LlmUsageError(f"{where}.role must be boss, subagent, or attacker")
        participant_id = call["participant_id"]
        if participant_id not in participant_roles:
            raise LlmUsageError(f"{where}.participant_id {participant_id!r} is not in participants")
        if call["role"] != participant_roles[participant_id]:
            raise LlmUsageError(f"{where}.role does not match participants inventory")

        call_accounting = call.get("accounting")
        if call_accounting is not None:
            if call_accounting not in VALID_ACCOUNTING:
                raise LlmUsageError(
                    f"{where}.accounting must be one of {sorted(VALID_ACCOUNTING)}, got {call_accounting!r}"
                )
            if call_accounting == ACCOUNTING_ESTIMATED and accounting == ACCOUNTING_EXACT:
                raise LlmUsageError(
                    f"{where}.accounting is 'estimated' but top-level accounting is 'provider-reported-exact'"
                )

        input_tokens = _integer(call.get("input_tokens"), "input_tokens", where)
        output_tokens = _integer(call.get("output_tokens"), "output_tokens", where)
        total_tokens = _integer(call.get("total_tokens"), "total_tokens", where)
        if total_tokens != input_tokens + output_tokens:
            raise LlmUsageError(
                f"{where}.total_tokens must equal input_tokens + output_tokens "
                f"({input_tokens + output_tokens})"
            )
        for field in ("cache_read_tokens", "cache_write_tokens", "reasoning_tokens"):
            if field in call:
                _integer(call[field], field, where)
    called = {call["participant_id"] for call in calls}
    missing = sorted(set(participant_roles) - called)
    if missing:
        raise LlmUsageError(f"{source}: missing usage records for participants: {', '.join(missing)}")
    return doc


def load_usage(run_dir: Path) -> dict | None:
    """Load and validate ``llm-usage.json`` if present.

    Returns ``None`` when the file is absent so runs without exact provider
    exports can still merge and finalize with documented estimates.
    """
    path = run_dir / USAGE_FILE
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise LlmUsageError(f"{path}: cannot read valid JSON: {exc}") from exc
    return validate_usage(doc, str(path))


def load_required_usage(run_dir: Path, completed: bool = False) -> dict | None:
    """Backwards-compatible wrapper around :func:`load_usage`."""
    _ = completed
    return load_usage(run_dir)


def aggregate_usage(doc: dict) -> dict:
    """Deterministically sum unique, already-validated call records."""
    validate_usage(doc)
    accounting = doc.get("accounting", ACCOUNTING_EXACT)
    calls = sorted(doc["calls"], key=lambda row: row["call_id"])
    result = {
        "input": sum(row["input_tokens"] for row in calls),
        "output": sum(row["output_tokens"] for row in calls),
        "total": sum(row["total_tokens"] for row in calls),
        "cache_read": sum(row.get("cache_read_tokens", 0) for row in calls),
        "cache_write": sum(row.get("cache_write_tokens", 0) for row in calls),
        "reasoning": sum(row.get("reasoning_tokens", 0) for row in calls),
    }
    out: dict[str, Any] = {
        **result,
        "accounting": accounting,
        "call_count": len(calls),
        "provenance": [
            {
                "call_id": row["call_id"],
                "source": row["source"],
                "participant_id": row["participant_id"],
                "role": row["role"],
                "model": row["model"],
            }
            for row in calls
        ],
    }
    method = doc.get("estimation_method") or doc.get("method")
    if method:
        out["estimation_method"] = method
    if doc.get("notes"):
        out["notes"] = doc["notes"]
    return out


def validate_model_run(
    model_run: Any,
    usage: dict | None = None,
    source: str = "model-run.json",
) -> str:
    """Validate ``model-run.json`` token counts and return finalization status.

    Returns ``"validated-exact"`` when backed by an exact ``llm-usage.json``
    (``accounting == "provider-reported-exact"``), or ``"estimated"`` when
    backed by an estimated ``llm-usage.json`` or direct structural validation
    without ``llm-usage.json``.
    """
    if not isinstance(model_run, dict):
        raise LlmUsageError(f"{source}: expected a JSON object")
    if model_run.get("schema") != "surface-harness/model-run" or model_run.get("schema_version") != "0.2":
        raise LlmUsageError(
            f"{source}: finalization requires surface-harness/model-run version '0.2'"
        )
    actual = _validate_token_triple(model_run.get("llm_tokens"), "llm_tokens", source)

    subagents = model_run.get("subagents")
    if subagents is None:
        subagents = []
    if not isinstance(subagents, list):
        raise LlmUsageError(f"{source}: subagents must be a list")

    subagent_triples: list[tuple[int, Any, dict[str, int]]] = []
    for index, subagent in enumerate(subagents):
        if not isinstance(subagent, dict):
            raise LlmUsageError(f"{source}: subagents[{index}] must be an object")
        triple = _validate_token_triple(
            subagent.get("llm_tokens"),
            f"subagents[{index}].llm_tokens",
            source,
        )
        subagent_triples.append((index, subagent.get("id"), triple))

    if usage is None:
        sub_in = sum(t["input"] for _, _, t in subagent_triples)
        sub_out = sum(t["output"] for _, _, t in subagent_triples)
        sub_tot = sum(t["total"] for _, _, t in subagent_triples)
        if sub_in > actual["input"] or sub_out > actual["output"] or sub_tot > actual["total"]:
            raise LlmUsageError(
                f"{source}: sum of subagents llm_tokens ({sub_in}/{sub_out}/{sub_tot}) "
                f"exceeds run llm_tokens ({actual['input']}/{actual['output']}/{actual['total']})"
            )
        return "estimated"

    expected = aggregate_usage(usage)
    for field in ("input", "output", "total"):
        if actual[field] != expected[field]:
            raise LlmUsageError(
                f"{source}: llm_tokens.{field} is {actual[field]}, but {USAGE_FILE} aggregates to {expected[field]}"
            )

    by_participant: dict[str, dict[str, int]] = {}
    for call in usage["calls"]:
        row = by_participant.setdefault(call["participant_id"], {"input": 0, "output": 0, "total": 0})
        for short, long in (("input", "input_tokens"), ("output", "output_tokens"), ("total", "total_tokens")):
            row[short] += call[long]

    represented = {call["participant_id"] for call in usage["calls"] if call["role"] != "subagent"}
    for index, participant_id, triple in subagent_triples:
        represented.add(participant_id)
        expected_row = by_participant.get(participant_id)
        if expected_row is None:
            raise LlmUsageError(f"{source}: subagents[{index}] {participant_id!r} has no usage provenance")
        for field in ("input", "output", "total"):
            if triple[field] != expected_row[field]:
                raise LlmUsageError(
                    f"{source}: subagents[{index}].llm_tokens.{field} does not match {USAGE_FILE}"
                )

    subagent_participants = {
        call["participant_id"] for call in usage["calls"] if call["role"] == "subagent"
    }
    missing = sorted(subagent_participants - represented)
    if missing:
        raise LlmUsageError(f"{source}: usage participants missing from model-run.json: {', '.join(missing)}")

    return "validated-exact" if expected["accounting"] == ACCOUNTING_EXACT else "estimated"
