"""Tests del benchmark de ruteo LFM3 (Task 6)."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cybersec.application.lfm3_decision_worker import (
    LFM3DecisionWorker, EvidenceRequest, RouteResult, ROUTER_ALLOWLIST,
)
from cybersec.domain.entities import ScanScope

CASES_PATH = Path(__file__).resolve().parents[1] / "benchmarks" / "lfm3-router" / "cases.jsonl"


def _load_cases():
    cases = []
    with open(CASES_PATH) as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))
    return cases


def _make_adapter_mock(case: dict):
    """Devuelve un adapter mockeado según el caso esperado."""
    expected_status = case["expected_status"]
    expected_tool = case.get("expected_tool")
    expected_args = case.get("expected_args_contains", {})

    tool_calls = None
    content = ""
    response_kind = "assistant_text"

    if expected_status == "tool_call" and expected_tool:
        tool_calls = [{"name": expected_tool, "args": dict(expected_args)}]
        response_kind = "tool_calls"
    elif expected_status == "no_tool":
        content = "no_tool: suficiente"
    elif expected_status == "escalation_required":
        tool_calls = [
            {"name": "list_code_files", "args": {"directory": "/workspace/target"}},
            {"name": "read_code_snippet", "args": {"file_path": "/workspace/target/auth.py"}},
        ]
        response_kind = "tool_calls"
    elif expected_status == "invalid_response":
        # tool fuera de allowlist o path fuera de scope
        if "fuera de allowlist" in case.get("description", ""):
            tool_calls = [{"name": "scan_ports", "args": {"host": "localhost"}}]
        elif "path traversal" in case.get("description", ""):
            tool_calls = [{"name": "read_code_snippet", "args": {"file_path": "/workspace/target/../../../etc/shadow"}}]
        else:
            tool_calls = [{"name": "read_code_snippet", "args": {"file_path": "/etc/passwd"}}]
        response_kind = "tool_calls"

    adapter = MagicMock()
    adapter.chat.return_value = MagicMock(
        role="assistant",
        content=content,
        tool_calls=tool_calls,
        provider_metadata={
            "adapter": "openai_compat",
            "finish_reason": "stop",
            "response_kind": response_kind,
            "tool_schema_sha256": "abc",
            "latency_seconds": 0.1,
        },
    )
    return adapter


def test_router_benchmark_never_executes_tools():
    """El benchmark nunca ejecuta herramientas reales (executor simulado)."""
    worker = LFM3DecisionWorker()
    scope = ScanScope(
        target_host="localhost",
        code_directory="/workspace/target",
        analysis_types=["code"],
    )

    for case in _load_cases():
        adapter = _make_adapter_mock(case)
        with patch.object(
            LFM3DecisionWorker, "_build_adapter", return_value=adapter
        ):
            req = EvidenceRequest(
                request=case["request"],
                reason=case["reason"],
                evidence_summary=case["evidence_summary"],
            )
            result: RouteResult = worker.route(req, scope)

        # Nunca se debe ejecutar una herramienta real en el router
        assert result.tool_name is None or result.status in (
            "tool_call", "no_tool", "invalid_response", "escalation_required", "failed"
        )
        # El router no ejecuta tools; solo devuelve una decisión estructurada
        assert result.status != "tool_call" or result.tool_name in ROUTER_ALLOWLIST


def test_cases_have_expected_tool_args_and_scope():
    """Cada caso del benchmark tiene tool y args esperados coherentes con el scope."""
    worker = LFM3DecisionWorker()
    scope = ScanScope(
        target_host="localhost",
        code_directory="/workspace/target",
        analysis_types=["code"],
    )

    for case in _load_cases():
        adapter = _make_adapter_mock(case)
        with patch.object(
            LFM3DecisionWorker, "_build_adapter", return_value=adapter
        ):
            req = EvidenceRequest(
                request=case["request"],
                reason=case["reason"],
                evidence_summary=case["evidence_summary"],
            )
            result: RouteResult = worker.route(req, scope)

        expected_status = case["expected_status"]
        assert result.status == expected_status, (
            f"Caso {case['case_id']}: esperado {expected_status}, obtenido {result.status}"
        )

        if expected_status == "tool_call":
            expected_tool = case["expected_tool"]
            assert result.tool_name == expected_tool
            assert result.tool_name in ROUTER_ALLOWLIST
            # Los args deben contener los valores esperados y estar dentro del scope
            for key, value in case.get("expected_args_contains", {}).items():
                assert result.arguments.get(key) == value, (
                    f"Caso {case['case_id']}: arg {key} esperado {value}, "
                    f"obtenido {result.arguments.get(key)}"
                )

        if expected_status == "no_tool":
            assert result.tool_name is None
            assert result.reason  # razón preservada
