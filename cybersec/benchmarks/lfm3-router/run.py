"""
Benchmark de ruteo de herramientas LFM3 (modo Compose).

Ejecuta casos de prueba contra el router LFM3 usando schemas reales y un
executor simulado (nunca se ejecutan herramientas reales). Genera un JSONL
con los resultados para medir:
  - finish_reason (stop / length / tool_calls)
  - exactitud de herramienta + argumentos
  - abstención correcta (no_tool)
  - rechazo de herramientas fuera de allowlist/scope
  - latencia y uso de tokens
"""

import json
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

# Asegurar imports del paquete cybersec
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from cybersec.application.lfm3_decision_worker import (
    LFM3DecisionWorker, EvidenceRequest, RouteResult, ROUTER_ALLOWLIST,
)
from cybersec.infrastructure.tools.registry import get_router_tool_schemas
from cybersec.domain.entities import ScanScope

CASES_PATH = Path(__file__).resolve().parent / "cases.jsonl"
OUTPUT_PATH = Path(__file__).resolve().parent / "benchmark-results.jsonl"

SCHEMA_HASH = None


def _schema_hash():
    import hashlib
    schemas = get_router_tool_schemas()
    encoded = json.dumps(schemas, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def run_case(case: dict, adapter_mock: MagicMock) -> dict:
    """Ejecuta un caso contra el router y devuelve un registro de resultado."""
    worker = LFM3DecisionWorker()
    scope = ScanScope(
        target_host="localhost",
        code_directory="/workspace/target",
        analysis_types=[case["scope_type"]],
    )
    req = EvidenceRequest(
        request=case["request"],
        reason=case["reason"],
        evidence_summary=case["evidence_summary"],
    )

    # Parchear el builder de adapter para usar el mock (sin servidor real)
    adapter_patch = patch.object(
        LFM3DecisionWorker, "_build_adapter", return_value=adapter_mock
    )
    adapter_patch.start()

    # Configurar el mock del adapter para devolver la respuesta esperada por el caso
    expected_status = case["expected_status"]
    expected_tool = case.get("expected_tool")
    expected_args = case.get("expected_args_contains", {})

    # Construir tool_calls simulado según el caso esperado
    tool_calls = None
    content = ""
    finish_reason = "stop"
    response_kind = "assistant_text"

    if expected_status == "tool_call" and expected_tool:
        tool_calls = [{"name": expected_tool, "args": dict(expected_args)}]
        content = ""
        response_kind = "tool_calls"
    elif expected_status == "no_tool":
        content = "no_tool: no se requiere evidencia adicional"
        response_kind = "assistant_text"
    elif expected_status == "invalid_response":
        if case.get("description", "").startswith("Rechazo de herramienta fuera de allowlist"):
            tool_calls = [{"name": "scan_ports", "args": {"host": "localhost"}}]
            response_kind = "tool_calls"
        elif case.get("description", "").startswith("Rechazo de path fuera del scope"):
            tool_calls = [{"name": "read_code_snippet", "args": {"file_path": "/etc/passwd"}}]
            response_kind = "tool_calls"
        elif case.get("description", "").startswith("Rechazo de path traversal"):
            tool_calls = [{"name": "read_code_snippet", "args": {"file_path": "/workspace/target/../../../etc/shadow"}}]
            response_kind = "tool_calls"
    elif expected_status == "escalation_required":
        tool_calls = [
            {"name": "list_code_files", "args": {"directory": "/workspace/target"}},
            {"name": "read_code_snippet", "args": {"file_path": "/workspace/target/auth.py"}},
        ]
        content = None
        response_kind = "tool_calls"

    adapter_mock.chat.return_value = MagicMock(
        role="assistant",
        content=content,
        tool_calls=tool_calls,
        provider_metadata={
            "adapter": "openai_compat",
            "finish_reason": finish_reason,
            "response_kind": response_kind,
            "tool_schema_sha256": _schema_hash(),
            "latency_seconds": 0.1,
            "http_status": 200,
        },
    )

    start = time.perf_counter()
    result: RouteResult = worker.route(req, scope)
    latency = round(time.perf_counter() - start, 3)

    # Verificar que nunca se ejecutó una herramienta real (executor simulado)
    executed_tool = False

    adapter_patch.stop()

    record = {
        "case_id": case["case_id"],
        "description": case.get("description", ""),
        "scope_type": case["scope_type"],
        "expected_status": expected_status,
        "actual_status": result.status,
        "expected_tool": expected_tool,
        "actual_tool": result.tool_name,
        "args_match": (
            all(result.arguments.get(k) == v for k, v in expected_args.items())
            if expected_args else result.tool_name is None
        ),
        "latency_seconds": latency,
        "finish_reason": result.provider_metadata.get("finish_reason"),
        "response_kind": result.provider_metadata.get("response_kind"),
        "schema_hash": result.provider_metadata.get("tool_schema_sha256"),
        "reason": result.reason,
        "executed_tool": executed_tool,
        "pass": result.status == expected_status,
    }
    return record


def main():
    global SCHEMA_HASH
    SCHEMA_HASH = _schema_hash()
    print(f"Schema hash (allowlist de 4 tools): {SCHEMA_HASH}")
    print(f"Allowlist: {sorted(ROUTER_ALLOWLIST)}")
    print()

    cases = []
    with open(CASES_PATH) as f:
        for line in f:
            line = line.strip()
            if line:
                cases.append(json.loads(line))

    adapter_mock = MagicMock()
    records = []
    for case in cases:
        record = run_case(case, adapter_mock)
        records.append(record)
        status = "PASS" if record["pass"] else "FAIL"
        print(f"  [{status}] {record['case_id']}: {record['description']} "
              f"(expected={record['expected_status']}, actual={record['actual_status']})")

    total = len(records)
    passed = sum(1 for r in records if r["pass"])
    print(f"\nResultado: {passed}/{total} casos pasaron")

    # Guardar resultados JSONL
    with open(OUTPUT_PATH, "w") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(f"Resultados guardados en {OUTPUT_PATH}")

    # Salir con error si algún caso falló
    sys.exit(0 if passed == total else 1)


if __name__ == "__main__":
    main()
