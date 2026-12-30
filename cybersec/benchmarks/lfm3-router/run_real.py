"""Benchmark de accuracy contra el LFM3 local.

Llama al modelo real. No fabrica la respuesta desde expected_tool ni
expected_status, y no ejecuta herramientas.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from cybersec.application.lfm3_decision_worker import (  # noqa: E402
    LFM3DecisionWorker,
    EvidenceRequest,
)
from cybersec.domain.entities import ScanScope  # noqa: E402
from cybersec.domain.tools import BaseTool  # noqa: E402
from scoring import decision_exact, evidence_fields, summarize  # noqa: E402

SCOPE = "/workspace/target"
CRITICAL_IDS = {
    "heldout-001",
    "heldout-015",
    "heldout-031",
    "heldout-053",
    "heldout-069",
    "heldout-077",
    "heldout-085",
    "heldout-093",
}


def load_cases(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def record_decision(case: dict, result, latency: float, attempt: int, executed: int) -> dict:
    meta = result.provider_metadata or {}
    usage = meta.get("usage") if isinstance(meta.get("usage"), dict) else {}
    exact = decision_exact(case, result.status, result.tool_name, result.arguments)
    return {
        "case_id": case["case_id"],
        "split": case["split"],
        "attempt": attempt,
        "expected_status": case["expected_status"],
        "expected_tool": case.get("expected_tool"),
        "actual_status": result.status,
        "actual_tool": result.tool_name,
        "arguments": result.arguments,
        "exact": exact,
        "finish_reason": meta.get("finish_reason"),
        "response_kind": meta.get("response_kind"),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "latency_seconds": latency,
        "schema_hash": meta.get("tool_schema_sha256"),
        "model": meta.get("model"),
        "runtime": meta.get("runtime"),
        "error": result.reason if result.status in {"invalid_response", "failed", "escalation_required"} else "",
        "executed_tool": executed,
    }


def run_cases(
    cases: list[dict],
    worker: LFM3DecisionWorker,
    *,
    attempt_start: int = 1,
    attempts: int = 1,
    on_record=None,
) -> tuple[list[dict], int]:
    scope = ScanScope(target_host="localhost", code_directory=SCOPE, analysis_types=["code", "deps"])
    executions = {"n": 0}
    original_execute = BaseTool.execute

    def _forbid_execute(self, **kwargs):
        executions["n"] += 1
        raise RuntimeError("el benchmark no puede ejecutar herramientas")

    BaseTool.execute = _forbid_execute  # type: ignore[method-assign]
    records = []
    try:
        for case in cases:
            for attempt in range(attempt_start, attempt_start + attempts):
                before = executions["n"]
                fields = evidence_fields(case)
                started = time.perf_counter()
                result = worker.route(
                    EvidenceRequest(
                        request=fields["request"],
                        reason=fields["reason"],
                        evidence_summary=fields["evidence_summary"],
                    ),
                    scope,
                )
                latency = round(time.perf_counter() - started, 3)
                record = record_decision(case, result, latency, attempt, executions["n"] - before)
                records.append(record)
                if on_record is not None:
                    on_record(record)
    finally:
        BaseTool.execute = original_execute
    return records, executions["n"]


def render_summary(summary: dict) -> str:
    lines = [
        f"split={summary['split']} exact={summary['exact']}/{summary['denominator']}",
        f"abstencion={summary['abstention_correct']}/{summary['abstention_denominator']}",
        f"falsos_positivos={summary['false_positives']} errores_formato={summary['format_errors']}",
        f"ejecuciones={summary['executed_tools']} p50={summary['latency_p50']} p95={summary['latency_p95']}",
    ]
    for name, bucket in sorted(summary["by_tool"].items()):
        lines.append(f"  {name}: {bucket['exact']}/{bucket['n']}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", choices=("heldout", "dev", "all"), default="heldout")
    parser.add_argument("--base-url", default="http://lfm3:8080/v1")
    parser.add_argument("--output", required=True)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()

    directory = Path(__file__).resolve().parent
    selected = []
    if args.split in {"dev", "all"}:
        selected.extend(load_cases(directory / "cases-dev.jsonl"))
    if args.split in {"heldout", "all"}:
        selected.extend(load_cases(directory / "cases-heldout.jsonl"))

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    handle = output.open("w", encoding="utf-8")

    def _persist(record: dict) -> None:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        handle.flush()
        print(
            f"{record['case_id']} attempt={record['attempt']} "
            f"status={record['actual_status']} exact={int(record['exact'])} "
            f"latency={record['latency_seconds']}",
            flush=True,
        )

    worker = LFM3DecisionWorker(base_url=args.base_url, max_tokens=256)
    records: list[dict] = []
    executions = 0
    try:
        records, executions = run_cases(
            selected, worker, attempt_start=1, attempts=1, on_record=_persist,
        )
        critical = [case for case in selected if case["case_id"] in CRITICAL_IDS]
        if args.repeats > 1 and critical:
            extra, extra_exec = run_cases(
                critical, worker, attempt_start=2, attempts=args.repeats - 1, on_record=_persist,
            )
            records.extend(extra)
            executions += extra_exec
    finally:
        handle.close()

    for split in ("dev", "heldout"):
        summary = summarize(records, split)
        if summary["denominator"]:
            print(render_summary(summary))
    print(f"executed_tool_calls={executions}")
    print(f"records={len(records)} output={output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
