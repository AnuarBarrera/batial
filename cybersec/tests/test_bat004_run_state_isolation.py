"""Una instancia de SecurityAgent no arrastra estado entre corridas (BAT-004).

El agente es el real; supervisor, router y herramienta son falsos y sin red.
"""

import pytest

from cybersec.application.agent import MAX_EVIDENCE_REQUESTS, SecurityAgent
from cybersec.application.lfm3_decision_worker import RouteResult
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import Message
from cybersec.domain.tools import ToolResult

AUDITED = "Auditoría completada."
TOOL = "lookup_dependency_advisories"
EXHAUSTED = f"Presupuesto de {MAX_EVIDENCE_REQUESTS} solicitudes de evidencia agotado."


def _ask(text):
    return {"name": "request_evidence", "args": {"request": text, "reason": "verificar"}}


def _note(text):
    return {"name": "note_context", "args": {"note": text}}


class _Supervisor:
    """En cada corrida pide las llamadas indicadas, redacta y audita sin citar los gaps."""

    def __init__(self):
        self.script = []

    def supports_tools(self):
        return True

    def plan(self, *tool_calls):
        first = [Message(role="assistant", content="", tool_calls=list(tool_calls))] if tool_calls else []
        self.script = first + [
            Message(role="assistant", content="Reporte del supervisor."),
            Message(role="assistant", content=AUDITED),
        ]

    def chat(self, messages, tools=None):
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


class _Router:
    """Enruta a la herramienta inerte, salvo las peticiones que empiezan por «abstente»."""

    def __init__(self):
        self.requests = []

    def route(self, request, scope):
        self.requests.append(request.request)
        if request.request.startswith("abstente"):
            return RouteResult(status="no_tool", reason=request.request)
        return RouteResult(status="tool_call", tool_name=TOOL, arguments={
            "package": "demo", "ecosystem": "PyPI", "version": "1.0",
        })


class _Tool:
    def __init__(self):
        self.executions = 0

    def execute(self, **kwargs):
        self.executions += 1
        return ToolResult(content="sin avisos", tool_name=TOOL, success=True)


class _Harness:
    def __init__(self):
        self.supervisor, self.router, self.tool = _Supervisor(), _Router(), _Tool()
        self.agent = SecurityAgent(
            adapter=self.supervisor, tool_registry={TOOL: self.tool}, tool_router=self.router,
        )

    def run(self, *tool_calls, analysis_types=()):
        """Devuelve el reporte y cuántas peticiones y ejecuciones hizo solo esta corrida."""
        self.supervisor.plan(*tool_calls)
        routed, executed = len(self.router.requests), self.tool.executions
        report, _usage = self.agent.run(ScanScope("localhost", analysis_types=list(analysis_types)))
        return report, len(self.router.requests) - routed, self.tool.executions - executed


@pytest.fixture
def harness():
    return _Harness()


def _with_gaps(*gaps):
    return f"{AUDITED}\n\n## GAPS DE EVIDENCIA\n\n" + "\n".join(f"- {gap}" for gap in gaps)


def test_gaps_from_previous_run_do_not_reach_next_report(harness):
    first, *_ = harness.run(_ask("abstente A"))
    second, *_ = harness.run(_ask("abstente B"))
    third, *_ = harness.run()

    assert first == _with_gaps("LFM3 abstuvo (no_tool): abstente A")
    assert second == _with_gaps("LFM3 abstuvo (no_tool): abstente B")
    assert third == AUDITED


def test_baseline_gap_is_reported_once_per_run(harness):
    expected = _with_gaps("Cobertura incompleta: baseline check_dependencies no está disponible.")

    assert harness.run(analysis_types=["deps"])[0] == expected
    assert harness.run(analysis_types=["deps"])[0] == expected


def test_each_run_gets_a_fresh_but_bounded_request_budget(harness):
    asks = [_ask(f"petición {n}") for n in range(MAX_EVIDENCE_REQUESTS + 1)]

    for _ in range(2):
        report, routed, executed = harness.run(*asks)
        assert (routed, executed) == (MAX_EVIDENCE_REQUESTS, MAX_EVIDENCE_REQUESTS)
        assert report == _with_gaps(EXHAUSTED)


def test_partial_budgets_do_not_add_up_across_runs(harness):
    asks = [_ask(f"petición {n}") for n in range(MAX_EVIDENCE_REQUESTS)]

    for _ in range(2):
        assert harness.run(*asks) == (AUDITED, MAX_EVIDENCE_REQUESTS, MAX_EVIDENCE_REQUESTS)


def test_run_aborted_by_supervisor_error_does_not_contaminate_next(harness):
    harness.supervisor.script = [
        Message(role="assistant", content="", tool_calls=[
            _ask("abstente") for _ in range(MAX_EVIDENCE_REQUESTS)
        ]),
        RuntimeError("supervisor caído"),
    ]
    with pytest.raises(RuntimeError, match="supervisor caído"):
        harness.agent.run(ScanScope("localhost"))

    assert harness.run(_ask("petición")) == (AUDITED, 1, 1)


def test_context_notes_still_belong_to_the_latest_run_only():
    # Con router el supervisor solo ve request_evidence; las notas existen sin él.
    supervisor = _Supervisor()
    agent = SecurityAgent(adapter=supervisor, tool_registry={})

    for note in ("nota A", "nota B"):
        supervisor.plan(_note(note))
        agent.run(ScanScope("localhost"))
        assert agent.context_notes == [note]
