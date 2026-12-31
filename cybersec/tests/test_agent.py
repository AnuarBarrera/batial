# cybersec/tests/test_agent.py
from unittest.mock import MagicMock, call
from cybersec.domain.llm_adapter import Message
from cybersec.domain.entities import ScanScope
from cybersec.domain.tools import ToolResult
from cybersec.application.agent import SecurityAgent

def _adapter(*responses):
    a = MagicMock()
    a.supports_tools.return_value = True
    a.chat.side_effect = list(responses)
    return a

def _tool(name, content="ok"):
    t = MagicMock()
    t.name = name
    t.execute.return_value = ToolResult(content=content, tool_name=name, success=True)
    return t

def test_agent_returns_text_on_first_response():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    result, _ = SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    assert "Sistema seguro" in result
    assert adapter.chat.call_count == 2

def test_agent_calls_tool_then_responds():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "check_configs", "args": {}}]),
        Message(role="assistant", content="2 problemas en SSH encontrados."),
    )
    tool = _tool("check_configs", "PermitRootLogin yes")
    agent = SecurityAgent(adapter=adapter, tool_registry={"check_configs": tool})
    result, _ = agent.run(ScanScope("localhost"))
    assert "2 problemas" in result
    tool.execute.assert_called_once()
    assert adapter.chat.call_count == 3

def test_agent_stops_at_max_iterations():
    loop_msg = Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}])
    final_msg = Message(role="assistant", content="Análisis parcial.")
    adapter = _adapter(*([loop_msg] * 10 + [final_msg]))
    tool = _tool("scan_ports", "22/tcp open")
    agent = SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}, max_iterations=3)
    result = agent.run(ScanScope("localhost"))
    assert adapter.chat.call_count <= 5

def test_agent_handles_unknown_tool_gracefully():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "ghost_tool", "args": {}}]),
        Message(role="assistant", content="Análisis completado."),
    )
    result, _ = SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    assert "completado" in result


def test_initial_prompt_requests_next_steps_section():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    sent_messages = adapter.chat.call_args[0][0]
    assert "PRÓXIMOS PASOS:" in sent_messages[0].content


def test_final_report_prompt_requests_next_steps_section():
    loop_msg = Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}])
    final_msg = Message(role="assistant", content="Análisis parcial.")
    adapter = _adapter(*([loop_msg] * 10 + [final_msg]))
    tool = _tool("scan_ports", "22/tcp open")
    agent = SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}, max_iterations=3)
    agent.run(ScanScope("localhost"))
    last_messages = adapter.chat.call_args[0][0]
    assert "PRÓXIMOS PASOS:" in last_messages[-1].content


def test_initial_prompt_requests_findings_json_section():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    sent_messages = adapter.chat.call_args[0][0]
    assert "HALLAZGOS_JSON:" in sent_messages[0].content


def test_initial_prompt_instructs_immediate_tool_use():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    sent_messages = adapter.chat.call_args[0][0]
    content = sent_messages[0].content.lower()
    assert "sin describir planes" in content
    assert "actúa de inmediato" in content


def test_initial_prompt_mentions_list_code_files_tool():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    sent_messages = adapter.chat.call_args[0][0]
    assert "list_code_files" in sent_messages[0].content


def test_initial_prompt_mentions_scan_code_security_tool():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    sent_messages = adapter.chat.call_args[0][0]
    assert "scan_code_security" in sent_messages[0].content


def test_initial_prompt_instructs_note_context_usage():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    sent_messages = adapter.chat.call_args[0][0]
    content = sent_messages[0].content
    assert "note_context" in content
    content_lower = content.lower()
    assert "contexto incorrecto" in content_lower
    assert "hallazgos_json" in content_lower


def test_initial_prompt_instructs_verifying_port_ownership_before_attribution():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    sent_messages = adapter.chat.call_args[0][0]
    content_lower = sent_messages[0].content.lower()
    assert "docker-compose" in content_lower
    assert "otro proyecto" in content_lower


def test_initial_prompt_lists_mandatory_security_file_patterns():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    sent_messages = adapter.chat.call_args[0][0]
    content = sent_messages[0].content.lower()
    for pattern in ["settings", "auth", "docker-compose", "middleware", ".env"]:
        assert pattern in content, f"falta el patrón obligatorio '{pattern}' en el prompt"


def test_final_report_prompt_requests_findings_json_section():
    loop_msg = Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}])
    final_msg = Message(role="assistant", content="Análisis parcial.")
    adapter = _adapter(*([loop_msg] * 10 + [final_msg]))
    tool = _tool("scan_ports", "22/tcp open")
    agent = SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}, max_iterations=3)
    agent.run(ScanScope("localhost"))
    last_messages = adapter.chat.call_args[0][0]
    assert "HALLAZGOS_JSON:" in last_messages[-1].content


def test_agent_runs_audit_pass_with_report_as_context():
    first_response = Message(
        role="assistant",
        content='Sistema seguro.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.',
    )
    audit_response = Message(
        role="assistant",
        content='Reporte auditado.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.',
    )
    adapter = _adapter(first_response, audit_response)
    result, _ = SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    assert adapter.chat.call_count == 2
    audit_messages = adapter.chat.call_args[0][0]
    assert "Sistema seguro" in audit_messages[-1].content
    assert result == audit_response.content


def test_audit_prompt_includes_report_and_checklist():
    first_response = Message(role="assistant", content="Reporte inicial.")
    audit_response = Message(role="assistant", content="Reporte auditado.")
    adapter = _adapter(first_response, audit_response)
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    audit_prompt = adapter.chat.call_args[0][0][-1].content
    assert "Reporte inicial." in audit_prompt
    assert "scan_code_security" in audit_prompt
    assert "HALLAZGOS_JSON" in audit_prompt


def test_audit_call_does_not_pass_tools():
    first_response = Message(role="assistant", content="Reporte inicial.")
    audit_response = Message(role="assistant", content="Reporte auditado.")
    adapter = _adapter(first_response, audit_response)
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    assert adapter.chat.call_args_list[1].kwargs == {}


def test_audit_falls_back_to_original_report_on_failure():
    first_response = Message(role="assistant", content="Reporte inicial.")
    adapter = _adapter(first_response, RuntimeError("auditor no disponible"))
    result, _ = SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    assert result == "Reporte inicial."


def test_agent_uses_audit_adapter_when_provided():
    first_response = Message(role="assistant", content="Reporte inicial.")
    audit_response = Message(role="assistant", content="Reporte auditado por modelo fuerte.")
    main_adapter = _adapter(first_response)
    audit_adapter = _adapter(audit_response)
    result, _ = SecurityAgent(
        adapter=main_adapter, tool_registry={}, audit_adapter=audit_adapter
    ).run(ScanScope("localhost"))
    main_adapter.chat.assert_called_once()
    audit_adapter.chat.assert_called_once()
    assert result == "Reporte auditado por modelo fuerte."


def test_agent_reports_progress_for_each_iteration():
    adapter = _adapter(
        Message(role="assistant", content="Reporte inicial."),
        Message(role="assistant", content="Reporte auditado."),
    )
    progress = []
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"), on_progress=progress.append)
    assert any("Analizando" in m for m in progress)


def test_agent_reports_progress_with_tool_name_when_executing_tool():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "check_configs", "args": {}}]),
        Message(role="assistant", content="Listo."),
        Message(role="assistant", content="Auditado."),
    )
    tool = _tool("check_configs", "PermitRootLogin yes")
    agent = SecurityAgent(adapter=adapter, tool_registry={"check_configs": tool})
    progress = []
    agent.run(ScanScope("localhost"), on_progress=progress.append)
    assert any("check_configs" in m for m in progress)


def test_on_iteration_called_with_tool_calls_each_loop():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}]),
        Message(role="assistant", content="Listo."),
        Message(role="assistant", content="Auditado."),
    )
    tool = _tool("scan_ports", "22/tcp open")
    iterations = []
    SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}).run(
        ScanScope("localhost"), on_iteration=lambda num, calls: iterations.append((num, calls))
    )
    assert len(iterations) == 2
    assert iterations[0] == (1, [{"name": "scan_ports", "args": {"host": "localhost"}}])
    assert iterations[1] == (2, [])


def test_on_iteration_called_with_empty_list_when_no_tool_calls():
    adapter = _adapter(
        Message(role="assistant", content="Reporte directo."),
        Message(role="assistant", content="Auditado."),
    )
    iterations = []
    SecurityAgent(adapter=adapter, tool_registry={}).run(
        ScanScope("localhost"), on_iteration=lambda num, calls: iterations.append((num, calls))
    )
    assert iterations == [(1, [])]


def test_agent_reports_progress_before_audit_pass():
    adapter = _adapter(
        Message(role="assistant", content="Reporte inicial."),
        Message(role="assistant", content="Reporte auditado."),
    )
    progress = []
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"), on_progress=progress.append)
    assert any("audit" in m.lower() for m in progress)


def test_output_format_instructions_define_severity_criteria():
    from cybersec.application.agent import _OUTPUT_FORMAT_INSTRUCTIONS
    text = _OUTPUT_FORMAT_INSTRUCTIONS
    assert "CRITERIOS DE SEVERIDAD" in text
    assert "Critical" in text and "High" in text and "Medium" in text and "Low" in text
    assert "no inventes hallazgos" in text.lower()
    assert "PERSISTEN" in text


def test_output_format_instructions_include_file_path_field():
    from cybersec.application.agent import _OUTPUT_FORMAT_INSTRUCTIONS
    text = _OUTPUT_FORMAT_INSTRUCTIONS
    assert "file_path" in text
    assert "hallazgos de red, logs" in text.lower()


def test_audit_prompt_checklist_aligns_secret_severity_with_persistence():
    first_response = Message(role="assistant", content="Reporte inicial.")
    audit_response = Message(role="assistant", content="Reporte auditado.")
    adapter = _adapter(first_response, audit_response)
    SecurityAgent(adapter=adapter, tool_registry={}).run(ScanScope("localhost"))
    audit_prompt = adapter.chat.call_args[0][0][-1].content
    assert "se guarda o persiste" in audit_prompt


def test_agent_traces_run_start_with_scope_info():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    tracer = MagicMock()
    SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer).run(
        ScanScope("localhost", code_directory="/tmp/proyecto",
                  analysis_types=["code"], log_files=["/var/log/auth.log"])
    )
    tracer.record.assert_any_call(
        "run_start",
        host="localhost",
        code_directory="/tmp/proyecto",
        analysis_types=["code"],
        log_files=["/var/log/auth.log"],
        max_iterations=15,
    )


def test_agent_traces_llm_response_with_tool_calls():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "check_configs", "args": {"path": "/etc/ssh"}}]),
        Message(role="assistant", content="2 problemas en SSH encontrados."),
    )
    tool = _tool("check_configs", "PermitRootLogin yes")
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={"check_configs": tool}, tracer=tracer)
    agent.run(ScanScope("localhost"))

    tracer.record.assert_any_call(
        "llm_response",
        iteration=1,
        has_tool_calls=True,
        tool_calls=[{"name": "check_configs", "args": {"path": "/etc/ssh"}}],
        content_preview="",
    )
    tracer.record.assert_any_call(
        "llm_response",
        iteration=2,
        has_tool_calls=False,
        tool_calls=[],
        content_preview="2 problemas en SSH encontrados.",
    )


def test_agent_traces_tool_result_with_metadata():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "read_code_snippet", "args": {"file_path": "/tmp/auth_service.py"}}
        ]),
        Message(role="assistant", content="Listo."),
    )
    content = "# /tmp/auth_service.py\n```python\npassword = 'x'\n```"
    tool = MagicMock()
    tool.name = "read_code_snippet"
    tool.execute.return_value = ToolResult(
        content=content, tool_name="read_code_snippet", success=True,
        metadata={"file_path": "/tmp/auth_service.py", "lines": 3, "truncated": False},
    )
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={"read_code_snippet": tool}, tracer=tracer)
    agent.run(ScanScope("localhost", code_directory="/tmp"))

    tracer.record.assert_any_call(
        "tool_result",
        iteration=1,
        name="read_code_snippet",
        args={"file_path": "/tmp/auth_service.py", "code_directory": "/tmp"},
        success=True,
        metadata={"file_path": "/tmp/auth_service.py", "lines": 3, "truncated": False},
        content_length=len(content),
    )


def test_agent_traces_tool_result_for_unknown_tool():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "ghost_tool", "args": {}}]),
        Message(role="assistant", content="Listo."),
    )
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer)
    agent.run(ScanScope("localhost"))

    expected_content = "Herramienta 'ghost_tool' no disponible."
    tracer.record.assert_any_call(
        "tool_result",
        iteration=1,
        name="ghost_tool",
        args={},
        success=False,
        metadata={},
        content_length=len(expected_content),
    )


def test_agent_traces_tool_result_when_tool_raises():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}]),
        Message(role="assistant", content="Listo."),
    )
    tool = MagicMock()
    tool.name = "scan_ports"
    tool.execute.side_effect = RuntimeError("boom")
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}, tracer=tracer)
    agent.run(ScanScope("localhost"))

    expected_content = "Error en scan_ports: boom"
    tracer.record.assert_any_call(
        "tool_result",
        iteration=1,
        name="scan_ports",
        args={"host": "localhost"},
        success=False,
        metadata={},
        content_length=len(expected_content),
    )


def test_agent_traces_loop_end_reason_no_tool_calls():
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    tracer = MagicMock()
    SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer).run(ScanScope("localhost"))
    tracer.record.assert_any_call("loop_end", reason="no_tool_calls", iteration=1)


def test_agent_traces_loop_end_reason_max_iterations():
    loop_msg = Message(role="assistant", content="", tool_calls=[{"name": "scan_ports", "args": {"host": "localhost"}}])
    final_msg = Message(role="assistant", content="Análisis parcial.")
    adapter = _adapter(*([loop_msg] * 3 + [final_msg]))
    tool = _tool("scan_ports", "22/tcp open")
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={"scan_ports": tool}, max_iterations=3, tracer=tracer)
    agent.run(ScanScope("localhost"))
    tracer.record.assert_any_call("loop_end", reason="max_iterations", iteration=3)


def test_agent_traces_audit_result_on_success():
    first_response = Message(role="assistant", content="Reporte inicial.")
    audit_response = Message(role="assistant", content="Reporte auditado.")
    adapter = _adapter(first_response, audit_response)
    tracer = MagicMock()
    SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer).run(ScanScope("localhost"))
    calls = [str(c) for c in tracer.record.call_args_list]
    assert any("audit_result" in c and "success=True" in c and "Reporte auditado." in c for c in calls)


def test_agent_traces_audit_result_on_failure():
    first_response = Message(role="assistant", content="Reporte inicial.")
    adapter = _adapter(first_response, RuntimeError("auditor no disponible"))
    tracer = MagicMock()
    SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer).run(ScanScope("localhost"))
    calls = [str(c) for c in tracer.record.call_args_list]
    assert any("audit_result" in c and "success=False" in c and "Reporte inicial." in c for c in calls)


def test_prefetch_returns_empty_when_no_code_directory():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    assert agent._prefetch_mandatory_files(None) == ""


def test_prefetch_returns_empty_when_list_code_files_tool_missing():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    assert agent._prefetch_mandatory_files("/tmp/proyecto") == ""


def test_prefetch_filters_reads_and_traces_mandatory_files():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="\n".join([
            "/tmp/proyecto/saas_chatbot/settings.py",
            "/tmp/proyecto/core/tenant_management/services/auth_service.py",
            "/tmp/proyecto/core/auth_config.py",
            "/tmp/proyecto/docker-compose.yml",
            "/tmp/proyecto/core/views.py",
        ]),
        tool_name="list_code_files", success=True,
        metadata={"directory": "/tmp/proyecto", "count": 5},
    )

    def fake_read(file_path="", **kwargs):
        content = f"# {file_path}\n```python\n# contenido de {file_path}\n```"
        return ToolResult(
            content=content, tool_name="read_code_snippet", success=True,
            metadata={"file_path": file_path, "lines": 1, "truncated": False},
        )
    read_tool = MagicMock()
    read_tool.name = "read_code_snippet"
    read_tool.execute.side_effect = fake_read

    tracer = MagicMock()
    agent = SecurityAgent(adapter=_adapter(), tool_registry={
        "list_code_files": list_tool, "read_code_snippet": read_tool,
    }, tracer=tracer)
    result = agent._prefetch_mandatory_files("/tmp/proyecto")

    assert "ARCHIVOS DE SEGURIDAD OBLIGATORIOS" in result
    assert "settings.py" in result
    assert "auth_service.py" in result
    assert "auth_config.py" in result
    assert "docker-compose.yml" in result
    assert "core/views.py" not in result
    assert read_tool.execute.call_count == 4

    list_tool.execute.assert_called_once_with(directory="/tmp/proyecto", code_directory="/tmp/proyecto")
    list_content_length = len(list_tool.execute.return_value.content)
    tracer.record.assert_any_call(
        "tool_result", iteration=0, name="list_code_files",
        args={"directory": "/tmp/proyecto"}, success=True,
        metadata={"directory": "/tmp/proyecto", "count": 5},
        content_length=list_content_length,
    )
    settings_content = (
        "# /tmp/proyecto/saas_chatbot/settings.py\n"
        "```python\n# contenido de /tmp/proyecto/saas_chatbot/settings.py\n```"
    )
    tracer.record.assert_any_call(
        "tool_result", iteration=0, name="read_code_snippet",
        args={"file_path": "/tmp/proyecto/saas_chatbot/settings.py"}, success=True,
        metadata={"file_path": "/tmp/proyecto/saas_chatbot/settings.py", "lines": 1, "truncated": False},
        content_length=len(settings_content),
    )


def test_prefetch_returns_empty_when_list_code_files_fails():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="Directorio no existe: /tmp/proyecto",
        tool_name="list_code_files", success=False,
        error="Directorio no existe: /tmp/proyecto",
    )
    read_tool = MagicMock()
    read_tool.name = "read_code_snippet"
    tracer = MagicMock()
    agent = SecurityAgent(adapter=_adapter(), tool_registry={
        "list_code_files": list_tool, "read_code_snippet": read_tool,
    }, tracer=tracer)
    assert agent._prefetch_mandatory_files("/tmp/proyecto") == ""
    read_tool.execute.assert_not_called()
    tracer.record.assert_any_call(
        "tool_result", iteration=0, name="list_code_files",
        args={"directory": "/tmp/proyecto"}, success=False,
        metadata={}, content_length=len("Directorio no existe: /tmp/proyecto"),
    )


def test_prefetch_returns_message_when_no_files_match():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="/tmp/proyecto/core/views.py\n/tmp/proyecto/core/models.py",
        tool_name="list_code_files", success=True,
        metadata={"directory": "/tmp/proyecto", "count": 2},
    )
    agent = SecurityAgent(adapter=_adapter(), tool_registry={"list_code_files": list_tool})
    result = agent._prefetch_mandatory_files("/tmp/proyecto")
    assert "No se encontraron archivos" in result


def test_prefetch_includes_error_line_when_read_code_snippet_fails():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="\n".join([
            "/tmp/proyecto/saas_chatbot/settings.py",
            "/tmp/proyecto/core/tenant_management/services/auth_service.py",
        ]),
        tool_name="list_code_files", success=True,
        metadata={"directory": "/tmp/proyecto", "count": 2},
    )

    def fake_read(file_path="", **kwargs):
        if "auth_service" in file_path:
            return ToolResult(
                content=f"Archivo no existe: {file_path}",
                tool_name="read_code_snippet", success=False,
                error=f"Archivo no existe: {file_path}",
            )
        return ToolResult(
            content=f"# {file_path}\n```python\nDEBUG = True\n```",
            tool_name="read_code_snippet", success=True,
            metadata={"file_path": file_path, "lines": 1, "truncated": False},
        )
    read_tool = MagicMock()
    read_tool.name = "read_code_snippet"
    read_tool.execute.side_effect = fake_read

    agent = SecurityAgent(adapter=_adapter(), tool_registry={
        "list_code_files": list_tool, "read_code_snippet": read_tool,
    })
    result = agent._prefetch_mandatory_files("/tmp/proyecto")

    assert "settings.py" in result
    assert "DEBUG = True" in result
    assert "error al leer este archivo" in result
    assert "auth_service.py" in result


def test_prefetch_handles_missing_read_code_snippet_tool():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="/tmp/proyecto/saas_chatbot/settings.py",
        tool_name="list_code_files", success=True,
        metadata={"directory": "/tmp/proyecto", "count": 1},
    )
    agent = SecurityAgent(adapter=_adapter(), tool_registry={"list_code_files": list_tool})
    result = agent._prefetch_mandatory_files("/tmp/proyecto")
    assert "settings.py" in result
    assert "error al leer este archivo" in result


def test_run_includes_prefetched_mandatory_files_in_initial_prompt():
    list_tool = MagicMock()
    list_tool.name = "list_code_files"
    list_tool.execute.return_value = ToolResult(
        content="/tmp/proyecto/core/tenant_management/services/auth_service.py",
        tool_name="list_code_files", success=True,
        metadata={"directory": "/tmp/proyecto", "count": 1},
    )
    read_tool = MagicMock()
    read_tool.name = "read_code_snippet"
    read_tool.execute.return_value = ToolResult(
        content=(
            "# /tmp/proyecto/core/tenant_management/services/auth_service.py\n"
            "```python\n'password': password,\n```"
        ),
        tool_name="read_code_snippet", success=True,
        metadata={
            "file_path": "/tmp/proyecto/core/tenant_management/services/auth_service.py",
            "lines": 1, "truncated": False,
        },
    )
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    agent = SecurityAgent(adapter=adapter, tool_registry={
        "list_code_files": list_tool, "read_code_snippet": read_tool,
    })
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))

    sent_messages = adapter.chat.call_args_list[0][0][0]
    assert "ARCHIVOS DE SEGURIDAD OBLIGATORIOS" in sent_messages[0].content
    assert "auth_service.py" in sent_messages[0].content
    assert "'password': password," in sent_messages[0].content


def test_agent_injects_code_directory_into_read_code_snippet_calls():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "read_code_snippet", "args": {"file_path": "/tmp/proyecto/app.py"}},
        ]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("read_code_snippet", "contenido")
    agent = SecurityAgent(adapter=adapter, tool_registry={"read_code_snippet": tool})
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    tool.execute.assert_called_once_with(file_path="/tmp/proyecto/app.py", code_directory="/tmp/proyecto")


def test_agent_injects_code_directory_into_check_dependencies_calls():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "check_dependencies", "args": {"package_managers": ["pip"]}},
        ]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("check_dependencies", "sin vulnerabilidades")
    agent = SecurityAgent(adapter=adapter, tool_registry={"check_dependencies": tool})
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    tool.execute.assert_called_once_with(package_managers=["pip"], code_directory="/tmp/proyecto")


def test_agent_injects_code_directory_into_list_code_files_calls():
    # nota: con code_directory configurado, el prefetch automático también
    # llama a list_code_files una vez antes del loop principal — se usa un
    # subdirectorio distinto en el tool_call del LLM para distinguir ambas
    # llamadas sin depender del orden.
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "list_code_files", "args": {"directory": "/tmp/proyecto/sub"}},
        ]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("list_code_files", "app.py")
    agent = SecurityAgent(adapter=adapter, tool_registry={"list_code_files": tool})
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    assert call(directory="/tmp/proyecto/sub", code_directory="/tmp/proyecto") in tool.execute.call_args_list


def test_agent_overrides_llm_supplied_code_directory_to_prevent_spoofing():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "read_code_snippet", "args": {
                "file_path": "/tmp/proyecto/app.py", "code_directory": "/",
            }},
        ]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("read_code_snippet", "contenido")
    agent = SecurityAgent(adapter=adapter, tool_registry={"read_code_snippet": tool})
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    tool.execute.assert_called_once_with(file_path="/tmp/proyecto/app.py", code_directory="/tmp/proyecto")


def test_agent_does_not_inject_code_directory_for_other_tools():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[{"name": "check_configs", "args": {}}]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("check_configs", "ok")
    agent = SecurityAgent(adapter=adapter, tool_registry={"check_configs": tool})
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    tool.execute.assert_called_once_with()


def test_agent_refuses_to_read_code_when_scope_has_no_code_directory():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "read_code_snippet", "args": {"file_path": "/tmp/proyecto/app.py"}},
        ]),
        Message(role="assistant", content="Listo."),
    )
    tool = _tool("read_code_snippet", "contenido")
    agent = SecurityAgent(adapter=adapter, tool_registry={"read_code_snippet": tool})
    agent.run(ScanScope("localhost"))
    tool.execute.assert_not_called()


def test_prefetch_scopes_list_and_read_calls_to_code_directory():
    list_tool = _tool("list_code_files", "/tmp/proyecto/settings.py")
    read_tool = MagicMock()
    read_tool.execute.return_value = ToolResult(
        content="# settings.py\n```python\nDEBUG = True\n```",
        tool_name="read_code_snippet", success=True,
        metadata={"file_path": "/tmp/proyecto/settings.py", "lines": 1, "truncated": False},
    )
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    agent = SecurityAgent(adapter=adapter, tool_registry={
        "list_code_files": list_tool, "read_code_snippet": read_tool,
    })
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto"))
    list_tool.execute.assert_called_once_with(directory="/tmp/proyecto", code_directory="/tmp/proyecto")
    read_tool.execute.assert_called_once_with(file_path="/tmp/proyecto/settings.py", code_directory="/tmp/proyecto")


def test_handle_note_context_records_note():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    content, success = agent._handle_note_context({"note": "Corre en un único contenedor Docker."})
    assert success is True
    assert content == "Nota registrada."
    assert agent.context_notes == ["Corre en un único contenedor Docker."]


def test_handle_note_context_rejects_empty_note():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    content, success = agent._handle_note_context({"note": "   "})
    assert success is False
    assert agent.context_notes == []


def test_handle_note_context_enforces_max_notes_limit():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    for i in range(15):
        agent._handle_note_context({"note": f"nota {i}"})
    content, success = agent._handle_note_context({"note": "nota 15"})
    assert success is False
    assert "15" in content
    assert len(agent.context_notes) == 15
    assert "nota 15" not in agent.context_notes


def test_handle_note_context_truncates_long_notes():
    agent = SecurityAgent(adapter=_adapter(), tool_registry={})
    content, success = agent._handle_note_context({"note": "x" * 305})
    assert success is True
    assert len(agent.context_notes[0]) == 301
    assert agent.context_notes[0].endswith("…")


def test_context_notes_reset_when_run_is_called_again():
    adapter = _adapter(
        Message(role="assistant", content="Sistema seguro."),
        Message(role="assistant", content="Auditado."),
    )
    agent = SecurityAgent(adapter=adapter, tool_registry={})
    agent._handle_note_context({"note": "nota de una corrida anterior"})
    assert agent.context_notes == ["nota de una corrida anterior"]
    agent.run(ScanScope("localhost"))
    assert agent.context_notes == []


def test_run_dispatches_note_context_without_hitting_registry():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "note_context", "args": {"note": "Corre en un único contenedor Docker, ambiente de desarrollo."}},
        ]),
        Message(role="assistant", content="Listo."),
        Message(role="assistant", content="Auditado."),
    )
    agent = SecurityAgent(adapter=adapter, tool_registry={})  # registry vacío a propósito
    agent.run(ScanScope("localhost"))
    assert agent.context_notes == ["Corre en un único contenedor Docker, ambiente de desarrollo."]
    second_call_messages = adapter.chat.call_args_list[1][0][0]
    tool_message = second_call_messages[-1]
    assert tool_message.tool_results == [{"name": "note_context", "content": "Nota registrada."}]


def test_agent_traces_note_context_tool_result():
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "note_context", "args": {"note": "Ambiente de desarrollo."}},
        ]),
        Message(role="assistant", content="Listo."),
        Message(role="assistant", content="Auditado."),
    )
    tracer = MagicMock()
    agent = SecurityAgent(adapter=adapter, tool_registry={}, tracer=tracer)
    agent.run(ScanScope("localhost"))
    tracer.record.assert_any_call(
        "tool_result",
        iteration=1,
        name="note_context",
        args={"note": "Ambiente de desarrollo."},
        success=True,
        metadata={},
        content_length=len("Nota registrada."),
    )


# ---------------------------------------------------------------------------
# Task 4: Baseline, supervisor fuerte y ejecución mediada por LFM3
# ---------------------------------------------------------------------------


def test_mandatory_baseline_runs_before_any_model_route():
    """scan_code_security y check_dependencies corren antes del loop del modelo."""
    scan_tool = _tool("scan_code_security", "bandit ok")
    dep_tool = _tool("check_dependencies", "npm audit ok")
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={"scan_code_security": scan_tool, "check_dependencies": dep_tool},
    )
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto", analysis_types=["code", "deps"]))
    scan_tool.execute.assert_called_once()
    dep_tool.execute.assert_called_once()
    # El loop del modelo no se invoca si el adapter responde sin tool calls
    assert adapter.chat.call_count == 2  # initial + final/audit


def test_baseline_respects_requested_analysis_types():
    """Baseline solo corre para los tipos solicitados."""
    scan_tool = _tool("scan_code_security", "ok")
    dep_tool = _tool("check_dependencies", "ok")
    adapter = _adapter(Message(role="assistant", content="Sistema seguro."))
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={"scan_code_security": scan_tool, "check_dependencies": dep_tool},
    )
    agent.run(ScanScope("localhost", code_directory="/tmp/proyecto", analysis_types=["code"]))
    scan_tool.execute.assert_called_once()
    dep_tool.execute.assert_not_called()


def test_supervisor_request_is_routed_by_lfm3_then_executed_once():
    """request_evidence pasa por LFM3 y la tool se ejecuta una vez."""
    from cybersec.application.lfm3_decision_worker import (
        LFM3DecisionWorker, EvidenceRequest, RouteResult,
    )

    read_tool = _tool("read_code_snippet", "contenido de auth.py")

    worker = MagicMock(spec=LFM3DecisionWorker)
    worker.route.return_value = RouteResult(
        status="tool_call",
        tool_name="read_code_snippet",
        arguments={"file_path": "/tmp/proyecto/auth.py", "code_directory": "/tmp/proyecto"},
        reason="",
        provider_metadata={},
        latency_seconds=0.1,
    )

    adapter = _adapter(
        Message(
            role="assistant", content="",
            tool_calls=[{"name": "request_evidence", "args": {
                "request": "leer auth.py", "reason": "verificar autenticación"}}],
        ),
        Message(role="assistant", content="Reporte final."),
    )
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={"read_code_snippet": read_tool},
        tool_router=worker,
    )
    result, _ = agent.run(ScanScope("localhost", code_directory="/tmp/proyecto", analysis_types=["code"]))

    worker.route.assert_called_once()
    er = worker.route.call_args[0][0]
    assert isinstance(er, EvidenceRequest)
    assert er.request == "leer auth.py"
    read_tool.execute.assert_called_once_with(
        file_path="/tmp/proyecto/auth.py", code_directory="/tmp/proyecto"
    )
    assert "Reporte final" in result


def test_tool_result_returns_to_supervisor_for_next_evidence_request():
    """Dos ciclos: resultado de tool vuelve al supervisor, que pide más."""
    from cybersec.application.lfm3_decision_worker import (
        LFM3DecisionWorker, EvidenceRequest, RouteResult,
    )

    list_tool = _tool("list_code_files", "app.py\nauth.py")
    read_tool = _tool("read_code_snippet", "contenido")

    worker = MagicMock(spec=LFM3DecisionWorker)
    worker.route.side_effect = [
        RouteResult(
            status="tool_call", tool_name="list_code_files",
            arguments={"directory": "/tmp/proyecto", "code_directory": "/tmp/proyecto"},
            reason="", provider_metadata={}, latency_seconds=0.1,
        ),
        RouteResult(
            status="tool_call", tool_name="read_code_snippet",
            arguments={"file_path": "/tmp/proyecto/auth.py", "code_directory": "/tmp/proyecto"},
            reason="", provider_metadata={}, latency_seconds=0.1,
        ),
    ]

    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "request_evidence", "args": {"request": "listar", "reason": "descubrir"}}]
        ),
        Message(role="assistant", content="", tool_calls=[
            {"name": "request_evidence", "args": {"request": "leer auth.py", "reason": "verificar"}}]
        ),
        Message(role="assistant", content="Reporte final."),
        Message(role="assistant", content="Reporte auditado."),  # para la auditoría
    )
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={"list_code_files": list_tool, "read_code_snippet": read_tool},
        tool_router=worker,
    )
    result, _ = agent.run(ScanScope("localhost", code_directory="/tmp/proyecto", analysis_types=["code"]))

    assert worker.route.call_count == 2
    assert list_tool.execute.call_count >= 1
    assert read_tool.execute.call_count >= 1
    assert "Reporte" in result


def test_lfm3_no_call_or_failure_marks_gap_and_supervisor_continues_or_escalates():
    """no_tool o fallo del router → gap, no cobertura completa."""
    from cybersec.application.lfm3_decision_worker import (
        LFM3DecisionWorker, EvidenceRequest, RouteResult,
    )

    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "request_evidence", "args": {"request": "evidencia obligatoria", "reason": "necesaria"}}]
        ),
        Message(role="assistant", content="Reporte con gap."),
    )

    worker = MagicMock(spec=LFM3DecisionWorker)
    worker.route.return_value = RouteResult(
        status="no_tool",
        reason="ninguna tool autorizada puede aportar esto",
        provider_metadata={},
        latency_seconds=0.1,
    )

    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={},
        tool_router=worker,
    )
    result, _ = agent.run(ScanScope("localhost", analysis_types=["code"]))

    worker.route.assert_called_once()
    assert "Reporte con gap" in result


def test_final_report_comes_from_strong_adapter_not_lfm3():
    """El informe final lo genera el adapter fuerte, nunca LFM3."""
    from cybersec.application.lfm3_decision_worker import (
        LFM3DecisionWorker, RouteResult,
    )

    adapter = _adapter(
        Message(role="assistant", content="Reporte del supervisor fuerte."),
    )
    worker = MagicMock(spec=LFM3DecisionWorker)
    worker.route.return_value = RouteResult(
        status="no_tool", reason="", provider_metadata={}, latency_seconds=0.1,
    )

    agent = SecurityAgent(
        adapter=adapter,
        audit_adapter=adapter,
        tool_registry={},
        tool_router=worker,
    )
    result, _ = agent.run(ScanScope("localhost"))

    # LFM3 nunca generó el reporte final
    worker.route.assert_not_called()
    assert "Reporte del supervisor fuerte" in result


def test_baseline_reaches_supervisor_in_the_user_turn_and_failure_is_a_gap():
    """El baseline va en el primer turno de usuario y un fallo queda como cobertura incompleta.

    El auditor puede reescribir el informe y borrar la sección; el resultado
    final igual conserva el gap.
    """
    scan_tool = _tool("scan_code_security", "bandit ok")
    dep_tool = MagicMock()
    dep_tool.name = "check_dependencies"
    dep_tool.execute.side_effect = RuntimeError("pip-audit ausente")
    adapter = _adapter(
        Message(role="assistant", content="SIN HALLAZGOS"),
        Message(role="assistant", content="SIN HALLAZGOS"),
    )
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={"scan_code_security": scan_tool, "check_dependencies": dep_tool},
    )
    result, _ = agent.run(
        ScanScope("localhost", code_directory="/tmp/proyecto", analysis_types=["code", "deps"])
    )
    first_messages = adapter.chat.call_args_list[0][0][0]
    assert first_messages[0].role == "user"
    assert "bandit ok" in first_messages[0].content
    assert "pip-audit ausente" in first_messages[0].content
    assert all(message.role != "tool" for message in first_messages)
    assert "## GAPS DE EVIDENCIA" in result
    assert "Cobertura incompleta" in result
    assert "check_dependencies" in result


def test_lfm3_route_trace_exposes_model_runtime_schema_and_outcome():
    """La traza de la decisión distingue modelo, runtime, schema, finish_reason y estado."""
    from cybersec.application.lfm3_decision_worker import LFM3DecisionWorker, RouteResult

    worker = MagicMock(spec=LFM3DecisionWorker)
    worker.route.return_value = RouteResult(
        status="no_tool",
        reason="ninguna tool aplica",
        provider_metadata={
            "finish_reason": "stop",
            "response_kind": "assistant_text",
            "tool_schema_sha256": "abc123",
            "model": "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M",
            "runtime": "cpu",
        },
        latency_seconds=0.2,
    )
    adapter = _adapter(
        Message(role="assistant", content="", tool_calls=[
            {"name": "request_evidence", "args": {"request": "puertos", "reason": "no aplica"}}
        ]),
        Message(role="assistant", content="Informe."),
        Message(role="assistant", content="Informe auditado."),
    )
    tracer = MagicMock()
    agent = SecurityAgent(
        adapter=adapter,
        tool_registry={},
        tool_router=worker,
        tracer=tracer,
    )
    result, _ = agent.run(ScanScope("localhost", analysis_types=["code"]))
    decision = next(
        call for call in tracer.record.call_args_list
        if call.args and call.args[0] == "lfm3_route_decision"
    )
    assert decision.kwargs["status"] == "no_tool"
    assert decision.kwargs["finish_reason"] == "stop"
    assert decision.kwargs["response_kind"] == "assistant_text"
    assert decision.kwargs["schema_hash"] == "abc123"
    assert decision.kwargs["model"] == "AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M"
    assert decision.kwargs["runtime"] == "cpu"
    assert "## GAPS DE EVIDENCIA" in result
    assert "ninguna tool aplica" in result


# ---------------------------------------------------------------------------
