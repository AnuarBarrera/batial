"""Offline integration coverage for the real LFM3 routing chain (BAT-002)."""

import json
from unittest.mock import MagicMock

import pytest

from cybersec.application.agent import SecurityAgent
from cybersec.application.lfm3_decision_worker import LFM3DecisionWorker
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import Message
from cybersec.domain.tools import ToolResult


class _SupervisorAdapter:
    """Deterministic supervisor; no model or network use."""

    def __init__(self):
        self.calls = 0
        self.tool_context = None

    def supports_tools(self):
        return True

    def chat(self, messages, tools=None):
        self.calls += 1
        if self.calls == 1:
            return Message(
                role="assistant",
                content="",
                tool_calls=[{
                    "name": "request_evidence",
                    "args": {"request": "leer auth.py", "reason": "validar autenticación"},
                }],
            )
        if self.calls == 2:
            self.tool_context = messages[-1]
            evidence = ""
            if self.tool_context.tool_results:
                evidence = self.tool_context.tool_results[0]["content"]
            return Message(role="assistant", content=f"Reporte supervisor: {evidence}")
        return Message(role="assistant", content="Auditoría completada.")


class _FakeReadTool:
    name = "read_code_snippet"

    def __init__(self):
        self.execute = MagicMock(return_value=ToolResult(
            content="AUTH_SOURCE_SENTINEL", tool_name=self.name, success=True,
        ))


class _FakeScanTool:
    name = "scan_ports"

    def __init__(self):
        self.execute = MagicMock(return_value=ToolResult(
            content="SCAN_SOURCE_SENTINEL", tool_name=self.name, success=True,
        ))


class _Response:
    status_code = 200

    def __init__(self, body):
        self.body = body

    def raise_for_status(self):
        return None

    def json(self):
        return self.body


def _body(name="read_code_snippet", arguments=None, finish_reason="tool_calls"):
    if arguments is None:
        arguments = {"file_path": "/workspace/project/auth.py"}
    encoded = arguments if isinstance(arguments, str) else json.dumps(arguments)
    return {
        "id": "offline-response",
        "model": "stub-model",
        "choices": [{
            "finish_reason": finish_reason,
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call-offline-1",
                    "type": "function",
                    "function": {"name": name, "arguments": encoded},
                }],
            },
        }],
    }


def _run_chain(monkeypatch, scope_dir, body):
    posts = []

    def fake_post(url, *, json, headers, timeout, allow_redirects):
        posts.append({"url": url, "payload": json, "headers": headers, "timeout": timeout})
        return _Response(body)

    monkeypatch.setattr(
        "cybersec.infrastructure.adapters.openai_compat.requests.post", fake_post,
    )
    supervisor = _SupervisorAdapter()
    tool = _FakeReadTool()
    scan_tool = _FakeScanTool()
    router = LFM3DecisionWorker(
        base_url="https://offline.invalid", model="stub-model", max_tokens=128,
    )
    agent = SecurityAgent(
        adapter=supervisor,
        tool_registry={"read_code_snippet": tool, "scan_ports": scan_tool},
        tool_router=router,
    )
    report, _usage = agent.run(ScanScope(
        "localhost", code_directory=str(scope_dir), analysis_types=[],
    ))
    return report, supervisor, tool, scan_tool, posts


def test_real_adapter_router_and_supervisor_execute_one_valid_tool_and_return_result(
    monkeypatch, tmp_path,
):
    report, supervisor, tool, scan_tool, posts = _run_chain(
        monkeypatch, tmp_path, _body(arguments={"file_path": str(tmp_path / "auth.py")}),
    )

    assert len(posts) == 1
    assert posts[0]["url"] == "https://offline.invalid/v1/chat/completions"
    sent_tools = posts[0]["payload"]["tools"]
    assert len(sent_tools) == 4
    assert {item["function"]["name"] for item in sent_tools} == {
        "list_code_files", "read_code_snippet", "lookup_dependency_advisories",
        "lookup_manifest_advisories",
    }
    tool.execute.assert_called_once_with(
        file_path=str(tmp_path / "auth.py"), code_directory=str(tmp_path),
    )
    assert supervisor.tool_context.role == "tool"
    assert "AUTH_SOURCE_SENTINEL" in supervisor.tool_context.tool_results[0]["content"]
    scan_tool.execute.assert_not_called()
    assert supervisor.calls == 3  # análisis, recepción del resultado y auditoría


@pytest.mark.parametrize(("case", "expected_reason"), [
    ("unknown-tool", "fuera de la allowlist"),
    ("out-of-scope-path", "file_path fuera del scope"),
    ("malformed-arguments", "OpenAICompatError"),
    ("malformed-response", "OpenAICompatError"),
    ("truncated-response", "finish_reason=length"),
])
def test_invalid_router_responses_create_gap_and_never_execute_tool(
    monkeypatch, tmp_path, case, expected_reason,
):
    if case == "unknown-tool":
        response = _body(name="scan_ports", arguments={"host": "localhost"})
    elif case == "out-of-scope-path":
        response = _body(arguments={"file_path": "/outside/auth.py"})
    elif case == "malformed-arguments":
        response = _body(arguments="{malformed-json")
    elif case == "malformed-response":
        response = {"id": "offline-response", "choices": []}
    else:
        response = _body(arguments={"file_path": str(tmp_path / "auth.py")}, finish_reason="length")

    report, supervisor, tool, scan_tool, posts = _run_chain(monkeypatch, tmp_path, response)

    assert len(posts) == 1
    tool.execute.assert_not_called()
    scan_tool.execute.assert_not_called()
    assert supervisor.tool_context.role == "tool"
    assert "GAPS DE EVIDENCIA" in report
    assert expected_reason in report
