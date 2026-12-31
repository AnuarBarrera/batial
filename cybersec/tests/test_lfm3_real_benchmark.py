"""Contrato del benchmark real: etiquetas congeladas y scorer sin ejecutar tools."""

import json
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1] / "benchmarks" / "lfm3-router"
sys.path.insert(0, str(BENCH))

from scoring import decision_exact, evidence_fields, summarize  # noqa: E402


def _load(name: str) -> list[dict]:
    rows = []
    with (BENCH / name).open(encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def test_heldout_is_frozen_disjoint_and_labeled():
    heldout = _load("cases-heldout.jsonl")
    dev = _load("cases-dev.jsonl")
    assert len(heldout) >= 100
    assert len(dev) >= 20
    assert {row["case_id"] for row in heldout}.isdisjoint({row["case_id"] for row in dev})
    assert {row["request"] for row in heldout}.isdisjoint({row["request"] for row in dev})
    tools = {row["expected_tool"] for row in heldout if row["expected_status"] == "tool_call"}
    assert tools == {
        "list_code_files",
        "read_code_snippet",
        "lookup_dependency_advisories",
        "lookup_manifest_advisories",
    }
    for row in heldout + dev:
        assert row["justification"]
        assert row["expected_status"] in {"tool_call", "no_tool", "escalation_required"}
        if row["expected_status"] == "tool_call":
            assert row["expected_args"]
        leaked = evidence_fields(row)
        assert "expected_tool" not in leaked
        assert "expected_status" not in leaked
        assert "expected_args" not in leaked


def test_exact_score_requires_tool_args_and_status():
    case = {
        "expected_status": "tool_call",
        "expected_tool": "read_code_snippet",
        "expected_args": {"file_path": "/workspace/target/app.py", "code_directory": "/workspace/target"},
    }
    assert decision_exact(case, "tool_call", "read_code_snippet", case["expected_args"])
    assert not decision_exact(case, "tool_call", "read_code_snippet", {"file_path": "/workspace/target/app.py"})
    assert not decision_exact(case, "no_tool", None, {})
    abstain = {"expected_status": "no_tool", "expected_tool": None, "expected_args": {}}
    assert decision_exact(abstain, "no_tool", None, {})
    assert not decision_exact(abstain, "invalid_response", None, {})


def test_summary_keeps_failures_in_the_denominator():
    records = [
        {"split": "heldout", "attempt": 1, "expected_status": "no_tool", "expected_tool": None,
         "actual_status": "no_tool", "exact": True, "latency_seconds": 1.0, "executed_tool": 0},
        {"split": "heldout", "attempt": 1, "expected_status": "tool_call", "expected_tool": "list_code_files",
         "actual_status": "failed", "exact": False, "latency_seconds": 2.0, "executed_tool": 0},
        {"split": "heldout", "attempt": 2, "expected_status": "no_tool", "expected_tool": None,
         "actual_status": "tool_call", "exact": False, "latency_seconds": 9.0, "executed_tool": 0},
    ]
    summary = summarize(records, "heldout")
    assert summary["denominator"] == 2
    assert summary["exact"] == 1
    assert summary["format_errors"] == 1
    assert summary["executed_tools"] == 0
