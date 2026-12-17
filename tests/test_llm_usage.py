import json

import pytest

from surface_harness.cli import main
from surface_harness.engagement import write_merged
from surface_harness.llm_usage import (
    ACCOUNTING_ESTIMATED,
    ACCOUNTING_EXACT,
    USAGE_SCHEMA,
    LlmUsageError,
    aggregate_usage,
    load_required_usage,
    load_usage,
    validate_model_run,
    validate_usage,
)
from surface_harness.models import ApexDomain, Finding, Surface
from surface_harness.report import write_all
from surface_harness.scope import load_scope


def usage(*calls, **extra):
    participants = []
    for row in calls:
        participant = {"participant_id": row["participant_id"], "role": row["role"]}
        if participant not in participants:
            participants.append(participant)
    return {
        "schema": USAGE_SCHEMA,
        "schema_version": "1.0",
        "complete": True,
        "participants": participants,
        "calls": list(calls),
        **extra,
    }


def call(call_id="boss-1", participant_id="boss", role="boss", input_tokens=10,
         output_tokens=4, total_tokens=14, **extra):
    return {
        "call_id": call_id,
        "source": "cursor/provider-usage",
        "participant_id": participant_id,
        "role": role,
        "model": "gpt-5.6-sol",
        "input_tokens": input_tokens,
        "output_tokens": output_tokens,
        "total_tokens": total_tokens,
        **extra,
    }


def _make_run(tmp_path):
    (tmp_path / "scope.yaml").write_text(
        "engagement: token-test\nclient: Test\nauthorization: {reference: SOW-1}\n"
        "targets:\n  - id: acme\n    domains: [acme.com]\n"
    )
    sc = load_scope(tmp_path)
    run_dir = sc.new_run()
    s = Surface(seeds=["acme.com"])
    s.meta = {"status": "complete", "started_at": "2026-12-02T10:00:00", "config": {"threshold": 0.7}}
    s.domains["acme.com"] = ApexDomain("acme.com", seed=True)
    s.findings.append(Finding("low", "email-dmarc", "acme.com", "No DMARC"))
    write_all(s, sc.target_dir("acme") / "runs" / "20261202-100000", 0.7)
    return sc, run_dir


def test_valid_usage_aggregates_deterministically_with_breakdowns():
    doc = usage(
        call("sub-1", "agent-1", "subagent", 7, 3, 10, cache_read_tokens=2, reasoning_tokens=1),
        call(cache_write_tokens=5),
    )
    assert aggregate_usage(doc) == {
        "input": 17,
        "output": 7,
        "total": 24,
        "cache_read": 2,
        "cache_write": 5,
        "reasoning": 1,
        "accounting": ACCOUNTING_EXACT,
        "call_count": 2,
        "provenance": [
            {"call_id": "boss-1", "source": "cursor/provider-usage", "participant_id": "boss",
             "role": "boss", "model": "gpt-5.6-sol"},
            {"call_id": "sub-1", "source": "cursor/provider-usage", "participant_id": "agent-1",
             "role": "subagent", "model": "gpt-5.6-sol"},
        ],
    }


def test_estimated_usage_preserves_accounting_and_method():
    doc = usage(
        call("boss-est", "boss", "boss", 1000, 200, 1200, source="cursor/transcript-estimate"),
        accounting=ACCOUNTING_ESTIMATED,
        estimation_method="multi-turn context accumulation from Cursor state.vscdb + JSONL transcripts",
    )
    agg = aggregate_usage(doc)
    assert agg["accounting"] == ACCOUNTING_ESTIMATED
    assert agg["estimation_method"].startswith("multi-turn context accumulation")
    assert agg["total"] == 1200


def test_estimated_call_cannot_hide_under_exact_accounting():
    doc = usage(
        call("boss-est", "boss", "boss", 100, 20, 120, accounting=ACCOUNTING_ESTIMATED),
        accounting=ACCOUNTING_EXACT,
    )
    with pytest.raises(LlmUsageError, match="top-level accounting"):
        validate_usage(doc)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("input_tokens", None, "exact non-negative integer"),
        ("output_tokens", -1, "non-negative"),
        ("total_tokens", 1.5, "exact non-negative integer"),
        ("input_tokens", True, "exact non-negative integer"),
    ],
)
def test_usage_rejects_missing_negative_and_non_integer(field, value, message):
    row = call()
    row[field] = value
    with pytest.raises(LlmUsageError, match=message):
        validate_usage(usage(row))


def test_usage_rejects_inconsistent_total_and_duplicate_provenance():
    with pytest.raises(LlmUsageError, match="must equal"):
        validate_usage(usage(call(total_tokens=15)))
    with pytest.raises(LlmUsageError, match="duplicated"):
        validate_usage(usage(call(), call()))


def test_usage_rejects_incomplete_or_omitted_participant():
    doc = usage(call())
    doc["complete"] = False
    with pytest.raises(LlmUsageError, match="complete must be true"):
        validate_usage(doc)
    doc["complete"] = True
    doc["participants"].append({"participant_id": "missing-agent", "role": "subagent"})
    with pytest.raises(LlmUsageError, match=r"missing usage records.*missing-agent"):
        validate_usage(doc)


def test_model_run_must_match_total_and_each_subagent():
    doc = usage(call(), call("sub-1", "agent-1", "subagent", 7, 3, 10))
    model_run = {
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 17, "output": 7, "total": 24},
        "subagents": [{"id": "agent-1", "llm_tokens": {"input": 7, "output": 3, "total": 10}}],
    }
    assert validate_model_run(model_run, doc) == "validated-exact"
    model_run["subagents"][0]["llm_tokens"]["total"] = 9
    with pytest.raises(LlmUsageError, match="must equal"):
        validate_model_run(model_run, doc)
    model_run["subagents"][0]["llm_tokens"] = {"input": 6, "output": 3, "total": 9}
    with pytest.raises(LlmUsageError, match="does not match"):
        validate_model_run(model_run, doc)


def test_model_run_validates_without_usage_file_as_estimated():
    model_run = {
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 17, "output": 7, "total": 24},
        "subagents": [{"id": "agent-1", "llm_tokens": {"input": 7, "output": 3, "total": 10}}],
    }
    assert validate_model_run(model_run, None) == "estimated"

    bad_sum = {
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 17, "output": 7, "total": 25},
        "subagents": [],
    }
    with pytest.raises(LlmUsageError, match="must equal"):
        validate_model_run(bad_sum, None)

    sub_exceeds = {
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 5, "output": 2, "total": 7},
        "subagents": [{"id": "agent-1", "llm_tokens": {"input": 7, "output": 3, "total": 10}}],
    }
    with pytest.raises(LlmUsageError, match="exceeds run llm_tokens"):
        validate_model_run(sub_exceeds, None)


def test_missing_usage_does_not_block_merge(tmp_path):
    assert load_usage(tmp_path) is None
    assert load_required_usage(tmp_path, completed=True) is None
    sc, run_dir = _make_run(tmp_path)
    doc = write_merged(sc)
    assert "llm_tokens" not in doc["usage"]
    assert (run_dir / "report.md").exists()


def test_merge_labels_estimated_vs_exact_in_report(tmp_path):
    sc, run_dir = _make_run(tmp_path)
    est = usage(
        call("boss-est", "boss", "boss", 100, 25, 125, source="cursor/transcript-estimate"),
        accounting=ACCOUNTING_ESTIMATED,
        estimation_method="transcript char estimate",
    )
    (run_dir / "llm-usage.json").write_text(json.dumps(est))
    doc = write_merged(sc)
    assert doc["usage"]["llm_tokens"]["accounting"] == ACCOUNTING_ESTIMATED
    report = (run_dir / "report.md").read_text()
    assert "100 input + 25 output = 125 total (estimated)" in report
    assert "(exact)" not in report


def test_finalize_cli_writes_exact_receipt(tmp_path):
    sc, run_dir = _make_run(tmp_path)
    doc = usage(call())
    (run_dir / "llm-usage.json").write_text(json.dumps(doc))
    write_merged(sc)
    (run_dir / "model-run.json").write_text(json.dumps({
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 10, "output": 4, "total": 14},
        "subagents": [],
    }))
    assert main(["finalize", str(run_dir)]) == 0
    receipt = json.loads((run_dir / "finalized.json").read_text())
    assert receipt["llm_usage"] == "validated-exact"
    assert receipt["usage_file"] == "llm-usage.json"


def test_finalize_cli_accepts_estimated_usage_file(tmp_path):
    sc, run_dir = _make_run(tmp_path)
    est = usage(
        call("boss-est", "boss", "boss", 100, 25, 125, source="cursor/transcript-estimate"),
        accounting=ACCOUNTING_ESTIMATED,
        estimation_method="state.vscdb + JSONL transcript estimate",
    )
    (run_dir / "llm-usage.json").write_text(json.dumps(est))
    write_merged(sc)
    (run_dir / "model-run.json").write_text(json.dumps({
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 100, "output": 25, "total": 125},
        "subagents": [],
    }))
    assert main(["finalize", str(run_dir)]) == 0
    receipt = json.loads((run_dir / "finalized.json").read_text())
    assert receipt["llm_usage"] == "estimated"
    assert receipt["usage_file"] == "llm-usage.json"
    assert receipt["estimation_method"] == "state.vscdb + JSONL transcript estimate"


def test_finalize_cli_accepts_direct_estimated_model_run_without_usage_file(tmp_path):
    sc, run_dir = _make_run(tmp_path)
    write_merged(sc)
    (run_dir / "model-run.json").write_text(json.dumps({
        "schema": "surface-harness/model-run",
        "schema_version": "0.2",
        "llm_tokens": {"input": 100, "output": 25, "total": 125},
        "subagents": [{"id": "sub-1", "llm_tokens": {"input": 40, "output": 10, "total": 50}}],
    }))
    assert main(["finalize", str(run_dir)]) == 0
    receipt = json.loads((run_dir / "finalized.json").read_text())
    assert receipt["llm_usage"] == "estimated"
    assert "usage_file" not in receipt
