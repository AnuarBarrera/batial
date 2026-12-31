"""Fallas propias halladas por Muse Ember 1.1: HTTP remoto, trace legible por otros y aceptados sin comprobar."""
import json
import os
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cybersec.application.report import ReportGenerator
from cybersec.cli import cli
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import Message, TokenUsage
from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter
from cybersec.infrastructure.tracing import RunTracer


@pytest.mark.parametrize("url", [
    "http://openrouter.ai/api", "http://8.8.8.8:8000", "http://localhost.evil.com", "http://127.0.0.1@evil.com",
    "HTTP://openrouter.ai", "ftp://localhost", "openrouter.ai/api", "http://[2606:4700::1111]/v1", "http://134744072",
])
def test_remote_plain_http_is_rejected(url):
    with pytest.raises(ValueError, match="https"):
        OpenAICompatAdapter(url, "m", api_key="k")


@pytest.mark.parametrize("url", [
    "https://openrouter.ai/api", "http://localhost:8000", "http://127.0.0.1:8080/v1", "http://[::1]:8000",
    "http://192.168.1.20:8000", "http://lfm3:8080/v1", "http://host.docker.internal:8000",
])
def test_https_and_own_network_are_allowed(url):
    OpenAICompatAdapter(url, "m", api_key="k")


def test_redirects_are_not_followed():
    reply = MagicMock(status_code=200)
    reply.json.return_value = {"choices": [{"message": {"content": "ok"}}]}
    with patch("cybersec.infrastructure.adapters.openai_compat.requests.post", return_value=reply) as post:
        OpenAICompatAdapter("https://x.example", "m").chat([Message(role="user", content="hola")])
    assert post.call_args.kwargs["allow_redirects"] is False


def test_trace_is_private_even_if_the_file_existed(tmp_path):
    path = tmp_path / "run.jsonl"
    path.write_text("viejo")
    path.chmod(0o644)
    old = os.umask(0)
    try:
        for target in (path, tmp_path / "nuevo.jsonl"):
            with RunTracer(target) as tracer:
                tracer.record("x")
            assert target.stat().st_mode & 0o777 == 0o600
    finally:
        os.umask(old)
    assert "viejo" not in path.read_text()


def test_trace_does_not_follow_links(tmp_path):
    victim = tmp_path / "importante"
    victim.write_text("datos")
    (tmp_path / "run.jsonl").symlink_to(victim)
    with pytest.raises(OSError):
        RunTracer(tmp_path / "run.jsonl")
    assert victim.read_text() == "datos"


def _report(reason, exceptions=""):
    finding = {"title": "Puerto 8000 abierto", "severity": "High", "status": "accepted", "accepted_reason": reason}
    text = f"HALLAZGOS_JSON:\n```json\n{json.dumps([finding])}\n```\n"
    return ReportGenerator().from_agent_output(text, ScanScope("localhost"), exceptions=exceptions).findings[0]


@pytest.mark.parametrize("reason,exceptions", [
    ("Es solo de desarrollo", ""), ("El equipo lo aprobó", "- Puerto 8000: uso interno documentado"),
    ("", "- Puerto 8000: uso interno documentado"), ("8000", "- Puerto 8000: uso interno documentado"),
    (None, "- Puerto 8000: uso interno documentado"),
])
def test_model_cannot_accept_a_finding_on_its_own(reason, exceptions):
    finding = _report(reason, exceptions)
    assert finding.status != "accepted" and finding.accepted_reason == ""


def test_acceptance_backed_by_the_exceptions_file_is_kept():
    finding = _report("uso interno  Documentado.", "- Puerto 8000: Uso interno documentado")
    assert finding.status == "accepted"


def _scan(monkeypatch, *args, env_model="de-env"):
    llm = MagicMock()
    llm.chat.side_effect = lambda *a, **k: Message(role="assistant", content="fin",
                                                   token_usage=TokenUsage(1_000_000, 1_000_000))
    monkeypatch.setattr("cybersec.config.OPENAI_COMPAT_BASE_URL", "https://x.example")
    monkeypatch.setattr("cybersec.config.OPENAI_COMPAT_MODEL", env_model)
    with patch("cybersec.infrastructure.adapters.openai_compat.OpenAICompatAdapter", return_value=llm) as adapter:
        result = CliRunner().invoke(cli, ["scan", "--adapter", "openai", "--type", "config", *args])
    assert result.exit_code == 0, result.output
    return adapter, result.output


def test_model_option_works_with_openai_adapter(monkeypatch):
    adapter, _ = _scan(monkeypatch, "--model", "meta/muse-ember-1.1")
    assert adapter.call_args.kwargs["model"] == "meta/muse-ember-1.1"


def test_cost_of_the_configured_model_is_shown(monkeypatch):
    _, output = _scan(monkeypatch, env_model="meta/muse-ember-1.1")
    assert "Costo estimado (meta/muse-ember-1.1): $0.84" in output  # 2 llamadas de 1M + 1M


def test_audit_model_is_used_with_openai_adapter(monkeypatch):
    adapter, _ = _scan(monkeypatch, "--audit-model", "otro/modelo")
    assert [c.kwargs["model"] for c in adapter.call_args_list] == ["de-env", "otro/modelo"]


def test_unsafe_url_gives_a_clear_message(monkeypatch):
    monkeypatch.setattr("cybersec.config.OPENAI_COMPAT_BASE_URL", "http://openrouter.ai/api")
    result = CliRunner().invoke(cli, ["scan", "--adapter", "openai", "--type", "config"])
    assert result.exit_code == 2 and "https" in result.output
