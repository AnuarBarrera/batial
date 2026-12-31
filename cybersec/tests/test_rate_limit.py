"""Límites por minuto: esperar en vez de agotar la cuota de un plan gratuito."""
import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cybersec.cli import cli
from cybersec.domain.llm_adapter import Message, TokenUsage
from cybersec.infrastructure.adapters.rate_limit import RateLimitedAdapter, RateLimiter


class Clock:
    def __init__(self):
        self.now, self.slept = 0.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class Provider:
    """Cuenta tokens como caracteres / 4 y falla si se superan los límites en 60 s."""
    def __init__(self, clock, rpm, tpm, latency=5):
        self.clock, self.rpm, self.tpm, self.latency, self.calls = clock, rpm, tpm, latency, []

    def chat(self, messages, tools=None):
        tokens = sum(len(m.content) for m in messages) // 4
        recent = [t for at, t in self.calls if self.clock.now - at < 60]
        assert len(recent) < self.rpm and sum(recent) + tokens <= self.tpm, "cuota agotada"
        self.calls.append((self.clock.now, tokens))
        self.clock.now += self.latency
        return Message(role="assistant", content="ok", token_usage=TokenUsage(tokens, 1))


def _adapter(rpm, tpm, latency=5):
    clock = Clock()
    provider = Provider(clock, rpm, tpm, latency)
    return RateLimitedAdapter(provider, RateLimiter(rpm, tpm, clock=clock, sleep=clock.sleep)), provider, clock


def test_growing_context_never_exceeds_tokens_per_minute():
    adapter, provider, clock = _adapter(15, 250_000)
    for step in range(1, 13):
        adapter.chat([Message(role="user", content="x" * 80_000 * step)])
    assert len(provider.calls) == 12 and clock.slept


def test_requests_per_minute_are_respected():
    adapter, provider, _ = _adapter(15, 250_000, latency=0.1)
    for _ in range(40):
        adapter.chat([Message(role="user", content="hola")])
    assert len(provider.calls) == 40


def test_no_wait_when_there_is_room():
    adapter, _, clock = _adapter(15, 250_000)
    for _ in range(3):
        adapter.chat([Message(role="user", content="x" * 1000)])
    assert clock.slept == []


@pytest.mark.parametrize("tpm,waits", [(["--max-tpm", "10"], True), ([], False)])
def test_scan_and_audit_share_the_limit(tpm, waits):
    llm = MagicMock()
    llm.chat.side_effect = lambda *a, **k: Message(role="assistant", content="HALLAZGOS_JSON:\n```json\n[]\n```\n",
                                                   token_usage=TokenUsage(10, 1))
    with patch("cybersec.cli._build_adapter", return_value=llm), \
            patch("cybersec.infrastructure.adapters.rate_limit.time.sleep"):
        result = CliRunner().invoke(cli, ["scan", "--adapter", "vertex", "--type", "config", *tpm])
    assert result.exit_code == 0, result.output
    assert ("Esperando" in result.output) is waits


def test_trace_records_tokens_of_each_call(tmp_path):
    llm = MagicMock()
    llm.chat.side_effect = lambda *a, **k: Message(role="assistant", content="fin", token_usage=TokenUsage(123, 4, 5))
    with patch("cybersec.cli._build_adapter", return_value=llm):
        CliRunner().invoke(cli, ["scan", "--adapter", "vertex", "--type", "config", "--trace-dir", str(tmp_path)])
    events = [json.loads(line) for line in next(tmp_path.glob("*.jsonl")).read_text().splitlines()]
    assert [e["input_tokens"] for e in events if e["event"] == "llm_call"] == [123, 123]
