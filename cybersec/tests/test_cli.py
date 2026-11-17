# cybersec/tests/test_cli.py
from unittest.mock import patch, MagicMock


@patch("cybersec.cli.config")
@patch("cybersec.infrastructure.adapters.gemini.GeminiAdapter")
def test_build_adapter_passes_temperature_to_gemini(mock_gemini_adapter, mock_config):
    mock_config.GEMINI_API_KEY = "fake-key"
    mock_config.GEMINI_MODEL = "gemini-3.1-flash-lite"

    from cybersec.cli import _build_adapter
    _build_adapter("gemini", model="gemini-3.5-flash", temperature=0.0)

    mock_gemini_adapter.assert_called_once_with(
        api_key="fake-key", model="gemini-3.5-flash", temperature=0.0,
        top_p=None, top_k=None,
    )


@patch("cybersec.cli.config")
@patch("cybersec.infrastructure.adapters.gemini.GeminiAdapter")
def test_build_adapter_passes_none_temperature_by_default(mock_gemini_adapter, mock_config):
    mock_config.GEMINI_API_KEY = "fake-key"
    mock_config.GEMINI_MODEL = "gemini-3.1-flash-lite"

    from cybersec.cli import _build_adapter
    _build_adapter("gemini")

    mock_gemini_adapter.assert_called_once_with(
        api_key="fake-key", model="gemini-3.1-flash-lite", temperature=None,
        top_p=None, top_k=None,
    )


@patch("cybersec.cli.config")
@patch("cybersec.infrastructure.adapters.gemini.GeminiAdapter")
def test_build_adapter_passes_top_p_top_k_to_gemini(mock_gemini_adapter, mock_config):
    mock_config.GEMINI_API_KEY = "fake-key"
    mock_config.GEMINI_MODEL = "gemini-3.1-flash-lite"

    from cybersec.cli import _build_adapter
    _build_adapter("gemini", temperature=0.0, top_p=0.1, top_k=1)

    mock_gemini_adapter.assert_called_once_with(
        api_key="fake-key", model="gemini-3.1-flash-lite", temperature=0.0,
        top_p=0.1, top_k=1,
    )


@patch("cybersec.cli.config")
@patch("cybersec.infrastructure.adapters.openai_compat.OpenAICompatAdapter")
def test_build_adapter_passes_api_key_to_openai_compat(mock_openai_adapter, mock_config):
    mock_config.OPENAI_COMPAT_BASE_URL = "https://openrouter.ai/api"
    mock_config.OPENAI_COMPAT_MODEL = "openai/gpt-4o"
    mock_config.OPENAI_COMPAT_API_KEY = "sk-or-fake"

    from cybersec.cli import _build_adapter
    _build_adapter("openai")

    mock_openai_adapter.assert_called_once_with(
        base_url="https://openrouter.ai/api", model="openai/gpt-4o", api_key="sk-or-fake",
    )


from click.testing import CliRunner

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
def test_scan_creates_trace_file_when_trace_dir_given(
    mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--trace-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    trace_files = list(tmp_path.glob("run-*.jsonl"))
    assert len(trace_files) == 1
    _, kwargs = mock_agent_cls.call_args
    assert kwargs["tracer"] is not None

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
def test_scan_defaults_exploration_to_temperature_zero_and_top_k_one(
    mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan"])

    assert result.exit_code == 0, result.output
    exploration_call = mock_build_adapter.call_args_list[0]
    assert exploration_call.kwargs["temperature"] == 0.0
    assert exploration_call.kwargs["top_k"] == 1


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
def test_scan_does_not_create_trace_file_by_default(
    mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan"])

    assert result.exit_code == 0, result.output
    _, kwargs = mock_agent_cls.call_args
    assert kwargs["tracer"] is None


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.PatchProposer")
@patch("cybersec.cli.write_patch_files", return_value={})
def test_scan_does_not_call_patch_proposer_by_default(
    mock_write_patches, mock_patch_proposer_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan"])

    assert result.exit_code == 0, result.output
    mock_patch_proposer_cls.assert_not_called()
    mock_write_patches.assert_not_called()


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.PatchProposer")
@patch("cybersec.cli.write_patch_files", return_value={"F001": "/tmp/patches/F001-x.patch"})
def test_scan_calls_patch_proposer_when_flag_given(
    mock_write_patches, mock_patch_proposer_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent
    mock_proposer = MagicMock()
    mock_patch_proposer_cls.return_value = mock_proposer

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--code-dir", str(tmp_path), "--propose-patches"])

    assert result.exit_code == 0, result.output
    mock_patch_proposer_cls.assert_called_once()
    mock_proposer.propose_all.assert_called_once()
    args, kwargs = mock_write_patches.call_args
    assert args[1] == "./patches"


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
def test_scan_propose_patches_without_code_dir_is_usage_error(
    mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check
):
    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--propose-patches"])

    assert result.exit_code != 0
    assert "--code-dir" in result.output


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.PatchProposer")
@patch("cybersec.cli.write_patch_files", return_value={})
def test_scan_uses_custom_patch_dir(
    mock_write_patches, mock_patch_proposer_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent
    mock_patch_proposer_cls.return_value = MagicMock()

    from cybersec.cli import cli
    runner = CliRunner()
    custom_dir = str(tmp_path / "mis-parches")
    result = runner.invoke(cli, ["scan", "--code-dir", str(tmp_path), "--propose-patches", "--patch-dir", custom_dir])

    assert result.exit_code == 0, result.output
    args, kwargs = mock_write_patches.call_args
    assert args[1] == custom_dir


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.write_context_notes", return_value="/tmp/proyecto/.cybersec-context.md")
def test_scan_writes_context_notes_file_when_code_dir_given(
    mock_write_context_notes, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent.context_notes = ["Corre en un único contenedor Docker."]
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--code-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    mock_write_context_notes.assert_called_once_with(str(tmp_path), ["Corre en un único contenedor Docker."])
    assert "Contexto detectado: /tmp/proyecto/.cybersec-context.md" in result.output


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.write_context_notes", return_value=None)
def test_scan_does_not_write_context_notes_without_code_dir(
    mock_write_context_notes, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent.context_notes = []
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan"])

    assert result.exit_code == 0, result.output
    mock_write_context_notes.assert_called_once_with(None, [])
    assert "Contexto detectado" not in result.output


@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.PatchProposer")
@patch("cybersec.cli.write_patch_files", return_value={})
@patch("cybersec.cli.write_context_notes", return_value="/tmp/x/.cybersec-context.md")
def test_scan_passes_context_notes_to_patch_proposer(
    mock_write_context_notes, mock_write_patches, mock_patch_proposer_cls,
    mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent.context_notes = ["Corre en un único contenedor Docker."]
    mock_agent_cls.return_value = mock_agent
    mock_proposer = MagicMock()
    mock_patch_proposer_cls.return_value = mock_proposer

    from cybersec.cli import cli
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", "--code-dir", str(tmp_path), "--propose-patches"])

    assert result.exit_code == 0, result.output
    _, kwargs = mock_proposer.propose_all.call_args
    assert kwargs["context_notes"] == "- Corre en un único contenedor Docker."

from cybersec.application.botpsy_worker import WorkerResult

def _worker_result(status="completed", reason="ok", evidence=None):
    return WorkerResult(
        status=status, reason=reason, summary="resumen botpsy",
        evidence=evidence if evidence is not None else [
            {"tool": "check_dependencies", "args": {}, "executed": True, "success": True,
             "content": "pip: sin vulns", "metadata": {"managers": ["pip"]}, "error": None},
        ],
        tool_calls=1, elapsed_seconds=1.5, coverage_gaps=["gap-ejemplo"],
    )

def _run_scan_with_worker(mock_worker_cls, status="completed", evidence=None, extra_args=None, tmp_path=None):
    mock_worker = MagicMock()
    mock_worker.run.return_value = _worker_result(status=status, evidence=evidence)
    mock_worker_cls.return_value = mock_worker
    return mock_worker

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.BotPsyWorker")
def test_cli_default_does_not_run_botpsy(
    mock_worker_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check
):
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    result = CliRunner().invoke(cli, ["scan"])

    assert result.exit_code == 0, result.output
    mock_worker_cls.assert_not_called()
    _, kwargs = mock_agent.run.call_args
    assert "EVIDENCIA CANDIDATA BOTPSY" not in (kwargs.get("botpsy_evidence") or "")

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.BotPsyWorker")
def test_cli_preflight_runs_worker_before_security_agent(
    mock_worker_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    mock_worker = _run_scan_with_worker(mock_worker_cls, status="completed")
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    call_order = []
    mock_worker.run.side_effect = lambda scope: (call_order.append("worker"), _worker_result())[1]
    mock_agent.run.side_effect = lambda *a, **kw: (call_order.append("agent"),
        ("Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.", TokenUsage()))[1]

    from cybersec.cli import cli
    result = CliRunner().invoke(cli, ["scan", "--botpsy-preflight", "--code-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert call_order == ["worker", "agent"]
    _, kwargs = mock_agent.run.call_args
    evidence = kwargs.get("botpsy_evidence") or ""
    assert "EVIDENCIA CANDIDATA BOTPSY (no verificada)" in evidence
    assert "completed" in evidence
    # el scope del worker coincide con el scope del auditor
    worker_scope = mock_worker.run.call_args[0][0]
    assert worker_scope.code_directory == str(tmp_path)

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.BotPsyWorker")
def test_cli_passes_partial_worker_status_to_auditor(
    mock_worker_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    _run_scan_with_worker(mock_worker_cls, status="escalation_required")
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    result = CliRunner().invoke(cli, ["scan", "--botpsy-preflight", "--code-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    _, kwargs = mock_agent.run.call_args
    evidence = kwargs.get("botpsy_evidence") or ""
    assert "escalation_required" in evidence
    assert "gap-ejemplo" in evidence
    mock_agent.run.assert_called_once()

@patch("cybersec.cli.check_preconditions", return_value=[])
@patch("cybersec.cli.get_registry", return_value={})
@patch("cybersec.cli._build_adapter")
@patch("cybersec.cli.SecurityAgent")
@patch("cybersec.cli.BotPsyWorker")
def test_cli_caps_auditor_evidence_explicitly(
    mock_worker_cls, mock_agent_cls, mock_build_adapter, mock_get_registry, mock_check, tmp_path
):
    huge_evidence = [
        {"tool": f"tool-{i}", "args": {}, "executed": True, "success": True,
         "content": "B" * 2000, "metadata": {}, "error": None}
        for i in range(50)
    ]
    _run_scan_with_worker(mock_worker_cls, status="completed", evidence=huge_evidence)
    mock_agent = MagicMock()
    from cybersec.domain.llm_adapter import TokenUsage
    mock_agent.run.return_value = (
        "Reporte.\nHALLAZGOS_JSON:\n```json\n[]\n```\nPRÓXIMOS PASOS:\n1. Nada.",
        TokenUsage(),
    )
    mock_agent_cls.return_value = mock_agent

    from cybersec.cli import cli
    result = CliRunner().invoke(cli, ["scan", "--botpsy-preflight", "--code-dir", str(tmp_path)])

    assert result.exit_code == 0, result.output
    _, kwargs = mock_agent.run.call_args
    evidence = kwargs.get("botpsy_evidence") or ""
    assert len(evidence) <= 31_000
    assert "TRUNCADA" in evidence
    mock_agent.run.assert_called_once()

@patch("cybersec.cli.check_preconditions", return_value=[])
def test_cli_preflight_rejects_non_loopback_endpoint(mock_check, monkeypatch, tmp_path):
    from cybersec import cli as cli_module
    monkeypatch.setattr(cli_module.config, "BOTPSY_BASE_URL", "http://192.168.1.50:18097")

    from cybersec.cli import cli
    result = CliRunner().invoke(cli, ["scan", "--botpsy-preflight", "--code-dir", str(tmp_path)])

    assert result.exit_code != 0
    assert "loopback" in result.output.lower() or "127.0.0.1" in result.output
