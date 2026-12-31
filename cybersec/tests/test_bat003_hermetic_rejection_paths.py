"""Rutas de abstención, rechazo y fallo de la cadena LFM3 real, offline (BAT-003).

Adapter, worker y agente son los reales. Solo se sustituyen `requests.post`, el
supervisor y las herramientas, que son espías inertes.
"""

import json
import socket
from types import SimpleNamespace

import pytest
import requests

from cybersec.application.agent import SecurityAgent
from cybersec.application.lfm3_decision_worker import ROUTER_ALLOWLIST, LFM3DecisionWorker
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import Message
from cybersec.domain.tools import ToolResult

AUDITED = "Auditoría completada."
# scan_ports no está en la allowlist: detecta también una ejecución indebida fuera de ella.
SPIED_TOOLS = sorted(ROUTER_ALLOWLIST | {"scan_ports"})


@pytest.fixture(autouse=True)
def _no_sockets(monkeypatch):
    """Cualquier intento de abrir un socket se registra y hace fallar la prueba.

    Se comprueba al final porque el worker captura las excepciones.
    """
    attempts = []

    def refuse(*args, **kwargs):
        attempts.append(args)
        raise AssertionError("la prueba intentó usar la red")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    yield
    assert attempts == []


class _Supervisor:
    """Pide evidencia una vez, cierra el análisis y audita sin repetir la causa."""

    def __init__(self):
        self.calls = 0
        self.evidence = None

    def supports_tools(self):
        return True

    def chat(self, messages, tools=None):
        self.calls += 1
        if self.calls == 1:
            return Message(role="assistant", content="", tool_calls=[{
                "name": "request_evidence",
                "args": {"request": "leer auth.py", "reason": "validar autenticación"},
            }])
        if self.calls == 2:
            self.evidence = messages[-1]
            return Message(role="assistant", content="Reporte del supervisor.")
        return Message(role="assistant", content=AUDITED)


class _Tracer:
    def __init__(self):
        self.events = []

    def record(self, event, **fields):
        self.events.append({"event": event, **fields})

    def named(self, event):
        return [item for item in self.events if item["event"] == event]


class _Response:
    def __init__(self, body, status_code=200):
        self.body = body
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}", response=self)

    def json(self):
        return self.body


def _tool_call(name, arguments):
    return {
        "id": f"call-{name}", "type": "function",
        "function": {"name": name, "arguments": json.dumps(arguments)},
    }


def _body(message, finish_reason="stop"):
    return {
        "id": "offline-response", "model": "stub-model",
        "choices": [{"finish_reason": finish_reason, "message": message}],
    }


class _Run:
    """Ejecuta la cadena completa; `outcome` es la respuesta o la excepción del transporte."""

    def __init__(self, monkeypatch, scope_dir, outcome):
        self.posts = []
        self.executed = []  # (tool, args) en orden, durante toda la corrida
        self.executed_before_routing = None

        def fake_post(url, **kwargs):
            self.posts.append(url)
            self.executed_before_routing = list(self.executed)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        monkeypatch.setattr(
            "cybersec.infrastructure.adapters.openai_compat.requests.post", fake_post,
        )
        self.tools = {name: self._spy(name) for name in SPIED_TOOLS}
        self.supervisor = _Supervisor()
        self.tracer = _Tracer()
        agent = SecurityAgent(
            adapter=self.supervisor,
            tool_registry=self.tools,
            tracer=self.tracer,
            tool_router=LFM3DecisionWorker(
                base_url="https://offline.invalid", model="stub-model", max_tokens=128,
            ),
        )
        # Contexto sintético sin directorio: evita el prefetch obligatorio del agente.
        self.report, _usage = agent.run(ScanScope(
            "example.invalid", code_directory=None, analysis_types=["general"],
        ))

    def _spy(self, name):
        def execute(**kwargs):
            self.executed.append((name, kwargs))
            return ToolResult(content="sin archivos", tool_name=name, success=True)

        return SimpleNamespace(execute=execute)

    def assert_rejected(self, *, status, error, gap, reason):
        """Cero tools durante toda la corrida, gap trazable y causa entregada al supervisor."""
        assert self.executed_before_routing == []
        assert self.executed == []

        assert self.posts == ["https://offline.invalid/v1/chat/completions"]
        assert self.supervisor.calls == 3  # análisis, cierre y auditoría: sin reintentos

        # El auditor simulado omite los gaps: si aparecen es porque el agente los conserva.
        assert self.report == f"{AUDITED}\n\n## GAPS DE EVIDENCIA\n\n- {gap}"

        [decision] = self.tracer.named("lfm3_route_decision")
        assert decision["status"] == status
        assert decision["tool_name"] is None
        assert decision["reason"] == reason

        [result] = self.tracer.named("tool_result")
        assert result["name"] == "request_evidence"
        assert result["success"] is False
        assert result["metadata"] == {"error": error, "reason": reason}

        [delivered] = self.supervisor.evidence.tool_results
        assert delivered["name"] == "request_evidence"
        assert reason in delivered["content"]
        return decision["provider_metadata"]


def test_abstention_without_tool_call_is_kept_as_gap(monkeypatch, tmp_path):
    reason = "Ninguna herramienta autorizada aporta esa evidencia."
    run = _Run(monkeypatch, tmp_path, _Response(_body({"role": "assistant", "content": reason})))

    metadata = run.assert_rejected(
        status="no_tool", error="no_tool",
        gap=f"LFM3 abstuvo (no_tool): {reason}", reason=reason,
    )
    assert metadata["response_kind"] == "assistant_text"
    assert metadata["tool_call_count"] == 0


@pytest.mark.parametrize("second", ["read_code_snippet", "list_code_files", "scan_ports"])
def test_two_tool_calls_escalate_without_running_either(monkeypatch, tmp_path, second):
    # La primera llamada es válida por sí sola: el rechazo solo puede venir de que son dos.
    second_args = {
        "read_code_snippet": {"file_path": str(tmp_path / "users.py")},
        "list_code_files": {"directory": str(tmp_path)},
        "scan_ports": {"host": "localhost"},
    }[second]
    message = {"role": "assistant", "content": None, "tool_calls": [
        _tool_call("read_code_snippet", {"file_path": str(tmp_path / "auth.py")}),
        _tool_call(second, second_args),
    ]}
    run = _Run(monkeypatch, tmp_path, _Response(_body(message, finish_reason="tool_calls")))

    reason = "más de una herramienta solicitada: ambigua"
    metadata = run.assert_rejected(
        status="escalation_required", error="escalation_required",
        gap=f"Escalamiento requerido: {reason}", reason=reason,
    )
    assert metadata["tool_call_count"] == 2
    assert [call["name"] for call in metadata["tool_calls"]] == ["read_code_snippet", second]


@pytest.mark.parametrize(("outcome", "cause"), [
    (requests.ConnectionError("conexión rechazada"), "ConnectionError"),
    (requests.Timeout("tiempo agotado"), "Timeout"),
    (_Response({}, status_code=503), "HTTPError"),
], ids=["connection", "timeout", "http-503"])
def test_transport_failure_leaves_gap_and_traced_cause(monkeypatch, tmp_path, outcome, cause):
    run = _Run(monkeypatch, tmp_path, outcome)

    reason = "error del worker: OpenAICompatError"
    metadata = run.assert_rejected(
        status="failed", error="worker_failed", gap=f"LFM3 falló: {reason}", reason=reason,
    )
    assert metadata["error"] == f"OpenAI-compatible request failed ({cause})."


@pytest.mark.parametrize(("body", "cause"), [
    ({"choices": [None]}, "choice inválido"),
    ({"choices": ["texto"]}, "choice inválido"),
    (_body("texto"), "message inválido"),
    (_body(["texto"]), "message inválido"),
], ids=["choice-null", "choice-text", "message-text", "message-list"])
def test_malformed_choice_or_message_leaves_gap_and_traced_cause(
    monkeypatch, tmp_path, body, cause,
):
    run = _Run(monkeypatch, tmp_path, _Response(body))

    reason = "error del worker: OpenAICompatError"
    metadata = run.assert_rejected(
        status="failed", error="worker_failed", gap=f"LFM3 falló: {reason}", reason=reason,
    )
    assert metadata["error"] == f"Respuesta OpenAI-compatible con {cause}."


@pytest.mark.parametrize("choice", [
    {"finish_reason": "stop"},
    {"finish_reason": "stop", "message": None},
], ids=["message-missing", "message-null"])
def test_missing_message_is_not_mistaken_for_abstention(monkeypatch, tmp_path, choice):
    run = _Run(monkeypatch, tmp_path, _Response({"choices": [choice]}))

    reason = "respuesta vacía: no es una abstención"
    metadata = run.assert_rejected(
        status="invalid_response", error="invalid_response",
        gap=f"LFM3 respuesta inválida: {reason}", reason=reason,
    )
    assert metadata["response_kind"] == "empty"
