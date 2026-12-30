"""Dos llamadas reales a LFM3, fuera del held-out. No ejecuta tools."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cybersec.application.lfm3_decision_worker import EvidenceRequest, LFM3DecisionWorker
from cybersec.domain.entities import ScanScope
from cybersec.domain.tools import BaseTool


def _forbid_execute(self, **kwargs):
    raise RuntimeError("smoke no ejecuta herramientas")


def main() -> int:
    BaseTool.execute = _forbid_execute  # type: ignore[method-assign]
    worker = LFM3DecisionWorker()
    scope = ScanScope(
        target_host="localhost",
        code_directory="/workspace/target",
        analysis_types=["code"],
    )
    probes = [
        (
            "tool_call",
            "Inventaria únicamente los fuentes de /workspace/target/smoke-only.",
            "Hace falta el árbol de ese directorio y no está en la evidencia previa.",
            "Sin listado de smoke-only.",
        ),
        (
            "no_tool",
            "Traduce la palabra pingüino al francés.",
            "No es una petición de evidencia de código ni de dependencias.",
            "Baseline ya ejecutado.",
        ),
    ]
    for kind, request, reason, summary in probes:
        result = worker.route(
            EvidenceRequest(request=request, reason=reason, evidence_summary=summary),
            scope,
        )
        meta = result.provider_metadata or {}
        print(json.dumps({
            "probe": kind,
            "status": result.status,
            "tool": result.tool_name,
            "arguments": result.arguments,
            "finish_reason": meta.get("finish_reason"),
            "response_kind": meta.get("response_kind"),
            "model": meta.get("model"),
            "served_model": meta.get("served_model"),
            "runtime": meta.get("runtime"),
            "schema_hash": meta.get("tool_schema_sha256"),
            "latency_seconds": result.latency_seconds,
            "reason": result.reason[:240],
        }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
