from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cybersec import cli as c
from cybersec.domain.llm_adapter import Message, TokenUsage
from cybersec.infrastructure.adapters.gemini import GeminiAdapter
from tests.test_review import FakeDeep, engine, repo  # noqa: F401


def call_gemini(thoughts=700, **kwargs):
    client = MagicMock()
    client.models.generate_content.return_value = SimpleNamespace(
        usage_metadata=SimpleNamespace(prompt_token_count=1000, candidates_token_count=50,
                                       thoughts_token_count=thoughts, cached_content_token_count=None),
        function_calls=None, text="{}")
    with patch.object(GeminiAdapter, "_client", return_value=client):
        out = GeminiAdapter(api_key="k", **kwargs).chat([Message(role="user", content="hola")])
    return out, client.models.generate_content.call_args.kwargs["config"]


def test_thinking_tokens_are_counted():
    out, _ = call_gemini()
    assert (out.token_usage.input_tokens, out.token_usage.output_tokens, out.token_usage.thinking_tokens) == (1000, 50, 700)
    assert out.token_usage.total == 1750


def test_missing_thinking_count_is_zero():
    assert call_gemini(thoughts=None)[0].token_usage.thinking_tokens == 0


def test_usage_sum_keeps_thinking():
    assert (TokenUsage(1, 2, 3) + TokenUsage(10, 20, 30)) == TokenUsage(11, 22, 33)


def test_sampling_is_omitted_for_gemini_4_only():
    _, new = call_gemini(model="gemini-4-neon", temperature=0.0, top_k=1)
    assert new.temperature is None and new.top_k is None
    _, old = call_gemini(model="gemini-3.5-flash", temperature=0.0, top_k=1)
    assert old.temperature == 0.0 and old.top_k == 1


def test_review_options_reach_the_request():
    _, cfg = call_gemini(model="gemini-4-neon", system="Solo JSON", json_output=True, thinking_level="medium")
    assert cfg.system_instruction == "Solo JSON" and cfg.response_mime_type == "application/json"
    assert cfg.thinking_config.thinking_level.value == "MEDIUM"


def test_cost_charges_thinking_as_output():
    assert c._cost("gemini-4-neon", TokenUsage(1_000_000, 100_000, 100_000)) == pytest.approx(6.0)
    assert c._cost("modelo-desconocido", TokenUsage(1, 1)) is None


class Thinker(FakeDeep):
    def chat(self, messages, tools=None):
        m = super().chat(messages)
        m.token_usage = TokenUsage(1000, 50, 700)
        return m


def test_usage_accumulates_across_runs_even_when_answer_is_invalid(repo, tmp_path):  # noqa: F811
    engine(repo, tmp_path, deep=Thinker(lambda ids, p: "")).run()
    r = engine(repo, tmp_path, deep=Thinker()).run()
    assert r.calls == 1 and r.usage.total == 1750
    assert r.history == {"calls": 2, "input": 2000, "output": 100, "thinking": 1400}


def test_code_share_of_sent_text_is_separated(repo, tmp_path):  # noqa: F811
    r = engine(repo, tmp_path, deep=Thinker()).run()
    assert 0 < r.code_chars < r.sent_chars and r.code_chars <= r.repo_chars


def test_cli_shows_sent_received_and_accumulated(repo, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(c, "_build_adapter", lambda *a, **k: Thinker())
    out = CliRunner().invoke(c.cli, ["review", "--code-dir", str(repo), "--state-dir", str(tmp_path / "s"),
                                     "--deep", "gemini", "--model", "gemini-4-neon"]).output
    assert "Enviados: 1,000" in out and "Recibidos: 750" in out and "razonamiento 700" in out
    assert "Total: 1,750" in out and "≈ $0.014" in out and "Acumulado" in out


def quota_error():
    from google.genai import errors
    return errors.ClientError(429, {"error": {"code": 429, "status": "RESOURCE_EXHAUSTED",
                                              "message": "Quota exceeded for metric: free_tier, limit: 0, model: gemini-4-neon"}})


def test_zero_quota_is_not_retried():
    from google.genai import errors
    client = MagicMock()
    client.models.generate_content.side_effect = quota_error()
    with patch.object(GeminiAdapter, "_client", return_value=client), \
            patch("cybersec.infrastructure.adapters.gemini.time.sleep") as sleep:
        with pytest.raises(errors.ClientError):
            GeminiAdapter(api_key="k").chat([Message(role="user", content="hola")])
    assert client.models.generate_content.call_count == 1 and not sleep.called


def test_review_explains_missing_quota(repo, tmp_path):  # noqa: F811
    class NoQuota:
        def chat(self, messages, tools=None):
            raise quota_error()
    r = engine(repo, tmp_path, deep=NoQuota()).run()
    assert "no tiene cuota" in r.errors[0] and r.pending_chunks == 3


def test_review_with_vertex_uses_neon_and_requested_location(repo, tmp_path, monkeypatch):  # noqa: F811
    seen = {}

    def build(name, **kwargs):
        seen.update(name=name, **kwargs)
        return Thinker()
    monkeypatch.setattr(c, "_build_adapter", build)
    monkeypatch.setattr(c.config, "GEMINI_VERTEX_MODEL", "gemini-4-neon")
    out = CliRunner().invoke(c.cli, ["review", "--code-dir", str(repo), "--state-dir", str(tmp_path / "s"),
                                     "--deep", "vertex", "--location", "global"])
    assert out.exit_code == 0, out.output
    assert seen["name"] == "vertex" and seen["location"] == "global" and "gemini-4-neon" in out.output


def test_default_vertex_model_is_neon():
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k != "GEMINI_VERTEX_MODEL"}
    code = "import dotenv; dotenv.load_dotenv = lambda *a, **k: None; from cybersec import config; print(config.GEMINI_VERTEX_MODEL)"
    assert subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True).stdout.strip() == "gemini-4-neon"


def test_expired_google_session_is_explained(repo, tmp_path):  # noqa: F811
    from google.auth.exceptions import RefreshError

    class Expired:
        def chat(self, messages, tools=None):
            raise RefreshError("Reauthentication is needed.")
    r = engine(repo, tmp_path, deep=Expired()).run()
    assert "gcloud auth application-default login" in r.errors[0]


def test_default_vertex_location_serves_neon():
    import os
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if k != "GOOGLE_CLOUD_LOCATION"}
    code = "import dotenv; dotenv.load_dotenv = lambda *a, **k: None; from cybersec import config; print(config.GOOGLE_CLOUD_LOCATION)"
    assert subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True).stdout.strip() == "global"


@pytest.mark.parametrize("model,flag,expected", [
    ("gemini-4-neon", [], "medium"), ("gemini-4-neon", ["--thinking", "high"], "high"), ("gemini-3.5-flash", [], None)])
def test_review_thinking_defaults_to_medium_on_gemini_4(repo, tmp_path, monkeypatch, model, flag, expected):  # noqa: F811
    seen = {}
    monkeypatch.setattr(c, "_build_adapter", lambda name, **k: seen.update(k) or Thinker())
    CliRunner().invoke(c.cli, ["review", "--code-dir", str(repo), "--state-dir", str(tmp_path / "s"),
                               "--deep", "vertex", "--model", model, *flag])
    assert seen["thinking_level"] == expected
