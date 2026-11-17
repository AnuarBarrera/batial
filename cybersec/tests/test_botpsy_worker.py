import json
from unittest.mock import MagicMock

import pytest

from cybersec.application.botpsy_worker import BotPsyWorker, WorkerResult
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import Message
from cybersec.domain.tools import ToolResult


def _adapter(*responses, error=None):
    a = MagicMock()
    a.supports_tools.return_value = True
    if error is not None:
        a.chat.side_effect = [*responses, error]
    else:
        a.chat.side_effect = list(responses)
    return a


def _tool(name, content="ok", success=True, metadata=None):
    t = MagicMock()
    t.name = name
    t.execute.return_value = ToolResult(
        content=content, tool_name=name, success=success, metadata=metadata or {},
    )
    return t


def _registry(**tools):
    return dict(tools)


def _scope(tmp_path):
    return ScanScope("localhost", code_directory=str(tmp_path), analysis_types=["code", "deps"])


def _call(*tool_calls):
    return Message(role="assistant", content="", tool_calls=[
        {"name": name, "args": args} for name, args in tool_calls
    ])


def _final(text="Exploración terminada."):
    return Message(role="assistant", content=text)


def test_worker_forces_scope_and_allowed_tools(tmp_path):
    target = tmp_path
    list_tool = _tool("list_code_files", content=f"{target}/a.py")
    scan_ports = _tool("scan_ports", content="22/tcp open")
    adapter = _adapter(
        _call(("list_code_files", {"directory": "/etc"})),
        _call(("scan_ports", {"host": "localhost"})),
        _final(),
    )
    worker = BotPsyWorker(
        adapter=adapter,
        tool_registry=_registry(list_code_files=list_tool, scan_ports=scan_ports),
    )

    result = worker.run(_scope(target))

    list_tool.execute.assert_called_once()
    assert list_tool.execute.call_args.kwargs["directory"] == str(target.resolve())
    scan_ports.execute.assert_not_called()
    assert any(e["tool"] == "scan_ports" and not e["success"] for e in result.evidence)
    assert result.tool_calls == 1


def test_worker_records_full_tool_evidence(tmp_path):
    long_content = "SECRETO-CONTEXTO " + ("x" * 2000)
    read_tool = _tool("read_code_snippet", content=long_content)
    adapter = _adapter(
        _call(("read_code_snippet", {"file_path": str(tmp_path / "app.py")})),
        _final(),
    )
    worker = BotPsyWorker(
        adapter=adapter,
        tool_registry=_registry(read_code_snippet=read_tool),
    )

    result = worker.run(_scope(tmp_path))

    assert result.evidence[0]["content"] == long_content
    # el contexto que ve el modelo va compactado a 500 caracteres
    second_call_messages = adapter.chat.call_args_list[1][0][0]
    tool_messages = [m for m in second_call_messages if m.role == "tool"]
    assert tool_messages
    for tr in tool_messages[0].tool_results:
        assert len(tr["content"]) <= 540
        assert long_content not in tr["content"]


def test_worker_escalates_repeated_identical_call(tmp_path):
    tool = _tool("check_dependencies", content="pip: Sin vulnerabilidades conocidas.")
    adapter = _adapter(
        _call(("check_dependencies", {"package_managers": ["pip"]})),
        _call(("check_dependencies", {"package_managers": ["pip"]})),
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(check_dependencies=tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert "repetida" in result.reason.lower()
    assert tool.execute.call_count == 1


def test_worker_escalates_requery_already_covered_by_manifest(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("Flask==2.2.2\n")
    manifest_tool = _tool(
        "lookup_manifest_advisories",
        content="1 advisory",
        metadata={
            "source": "OSV.dev",
            "manifest": str(manifest.resolve()),
            "queried": 1,
            "skipped_lines": [],
            "coverage_status": "complete",
            "queried_packages": [
                {"package": "Flask", "ecosystem": "PyPI", "version": "2.2.2", "line": 1, "success": True, "advisories": []},
            ],
        },
    )
    adapter = _adapter(
        _call(("lookup_manifest_advisories", {"manifest_path": str(manifest)})),
        _call(("lookup_manifest_advisories", {"manifest_path": str(manifest)})),
    )
    worker = BotPsyWorker(
        adapter=adapter, tool_registry=_registry(lookup_manifest_advisories=manifest_tool),
    )

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert "cubiert" in result.reason.lower() or "repetida" in result.reason.lower()
    assert manifest_tool.execute.call_count == 1


def test_worker_escalates_on_turn_budget(tmp_path):
    read_tool = _tool("read_code_snippet")
    # una llamada distinta por turno para evadir el breaker de repetición
    responses = [
        _call(("read_code_snippet", {"file_path": str(tmp_path / f"f{i}.py")}))
        for i in range(10)
    ]
    adapter = _adapter(*responses)
    read_tool.execute.side_effect = lambda **kw: ToolResult(
        content=f"contenido de {kw['file_path']}", tool_name="read_code_snippet", success=True,
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(read_code_snippet=read_tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert "turno" in result.reason.lower() or "budget" in result.reason.lower() or "límite" in result.reason.lower()


def test_worker_escalates_on_call_budget(tmp_path):
    read_tool = _tool("read_code_snippet")
    read_tool.execute.side_effect = lambda **kw: ToolResult(
        content=f"contenido de {kw['file_path']}", tool_name="read_code_snippet", success=True,
    )
    # 4 llamadas por turno × 5 turnos = 20 > 16 tool calls
    responses = [
        _call(*[("read_code_snippet", {"file_path": str(tmp_path / f"t{i}_f{j}.py")}) for j in range(4)])
        for i in range(5)
    ]
    adapter = _adapter(*responses)
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(read_code_snippet=read_tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert result.tool_calls <= 16


def test_worker_fails_on_adapter_error_preserving_evidence(tmp_path):
    tool = _tool("check_dependencies", content="pip: vuln encontrada")
    adapter = _adapter(
        _call(("check_dependencies", {"package_managers": ["pip"]})),
        error=RuntimeError("llama.cpp se cayó"),
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(check_dependencies=tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "failed"
    assert "llama.cpp se cayó" in result.reason
    assert len(result.evidence) == 1
    assert result.evidence[0]["content"] == "pip: vuln encontrada"


def test_worker_escalates_when_ledger_findings_limit_exceeded(tmp_path):
    tool = _tool("check_dependencies")
    tool.execute.side_effect = lambda **kw: ToolResult(
        content=f"vuln-{kw.get('package_managers')}", tool_name="check_dependencies", success=True,
    )
    responses = [
        _call(("check_dependencies", {"package_managers": ["pip", str(i)]}))
        for i in range(6)
    ]
    adapter = _adapter(*responses)
    worker = BotPsyWorker(
        adapter=adapter,
        tool_registry=_registry(check_dependencies=tool),
        max_findings=3,
    )

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert result.status != "completed"
    assert "ledger" in result.reason.lower() or "límite" in result.reason.lower() or "findings" in result.reason.lower()


def test_worker_escalates_when_ledger_bytes_limit_exceeded(tmp_path):
    big_content = "A" * 4096
    tool = _tool("scan_code_security", content=big_content)
    adapter = _adapter(
        _call(("scan_code_security", {"directory": str(tmp_path)})),
        _final(),
    )
    worker = BotPsyWorker(
        adapter=adapter,
        tool_registry=_registry(scan_code_security=tool),
        max_ledger_bytes=2048,
    )

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert result.status != "completed"


def test_worker_default_ledger_limits(tmp_path):
    worker = BotPsyWorker(adapter=_adapter(_final()), tool_registry={})
    assert worker.max_findings == 100
    assert worker.max_ledger_bytes == 1_048_576
    assert worker.max_turns == 8
    assert worker.max_tool_calls == 16


def test_worker_escalates_when_tool_fails(tmp_path):
    tool = _tool("scan_code_security", content="bandit falló", success=False)
    adapter = _adapter(
        _call(("scan_code_security", {"directory": str(tmp_path)})),
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(scan_code_security=tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "escalation_required"
    assert "scan_code_security" in result.reason


def test_worker_completes_and_reports_gaps(tmp_path):
    manifest_tool = _tool(
        "lookup_manifest_advisories",
        content="cobertura parcial",
        metadata={
            "source": "OSV.dev",
            "manifest": str((tmp_path / "requirements.txt").resolve()),
            "queried": 1,
            "skipped_lines": [2],
            "coverage_status": "partial",
            "queried_packages": [
                {"package": "Flask", "ecosystem": "PyPI", "version": "2.2.2", "line": 1, "success": True, "advisories": []},
            ],
        },
    )
    adapter = _adapter(
        _call(("lookup_manifest_advisories", {"manifest_path": str(tmp_path / "requirements.txt")})),
        _final("Revisé dependencias; falta cubrir rangos."),
    )
    worker = BotPsyWorker(
        adapter=adapter, tool_registry=_registry(lookup_manifest_advisories=manifest_tool),
    )

    result = worker.run(_scope(tmp_path))

    assert result.status == "completed"
    assert result.coverage_gaps
    assert any("parcial" in gap for gap in result.coverage_gaps)
    assert result.elapsed_seconds >= 0


def test_worker_rejects_path_escape_in_read(tmp_path):
    read_tool = _tool("read_code_snippet", content="root:x:0:0")
    adapter = _adapter(
        _call(("read_code_snippet", {"file_path": "/etc/passwd"})),
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(read_code_snippet=read_tool))

    result = worker.run(_scope(tmp_path))

    read_tool.execute.assert_not_called()
    assert result.status == "escalation_required"
    assert any(e["tool"] == "read_code_snippet" and not e["success"] for e in result.evidence)


def test_worker_read_within_target_gets_scope(tmp_path):
    target_file = tmp_path / "app.py"
    target_file.write_text("print('hola')")
    read_tool = _tool("read_code_snippet", content="print('hola')")
    adapter = _adapter(
        _call(("read_code_snippet", {"file_path": str(target_file)})),
        _final(),
    )
    worker = BotPsyWorker(adapter=adapter, tool_registry=_registry(read_code_snippet=read_tool))

    result = worker.run(_scope(tmp_path))

    assert result.status == "completed"
    assert read_tool.execute.call_args.kwargs["code_directory"] == str(tmp_path.resolve())
