"""Puntuación del benchmark real de LFM3.

No construye respuestas a partir de las etiquetas y no ejecuta herramientas.
"""

from __future__ import annotations


def decision_exact(case: dict, status: str, tool_name: str | None, arguments: dict | None) -> bool:
    """Tool, argumentos completos y estado tienen que coincidir con la etiqueta."""
    if status != case["expected_status"]:
        return False
    if case["expected_status"] != "tool_call":
        return tool_name is None
    return tool_name == case["expected_tool"] and (arguments or {}) == case["expected_args"]


def evidence_fields(case: dict) -> dict:
    """Campos que sí se envían al modelo. Las etiquetas no entran aquí."""
    return {
        "request": case["request"],
        "reason": case["reason"],
        "evidence_summary": case.get("evidence_summary") or "",
    }


def percentile(values: list[float], pct: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = round((pct / 100) * (len(ordered) - 1))
    index = max(0, min(len(ordered) - 1, index))
    return ordered[index]


def summarize(records: list[dict], split: str) -> dict:
    subset = [record for record in records if record.get("split") == split and record.get("attempt", 1) == 1]
    denominator = len(subset)
    exact = [record for record in subset if record["exact"]]
    by_tool: dict[str, dict] = {}
    for record in subset:
        key = record.get("expected_tool") or record["expected_status"]
        bucket = by_tool.setdefault(key, {"n": 0, "exact": 0})
        bucket["n"] += 1
        bucket["exact"] += int(record["exact"])

    abstentions = [record for record in subset if record["expected_status"] == "no_tool"]
    abstention_ok = [record for record in abstentions if record["actual_status"] == "no_tool"]
    false_positives = [record for record in abstentions if record["actual_status"] == "tool_call"]
    format_errors = [
        record for record in subset
        if record["actual_status"] in {"invalid_response", "failed", "escalation_required"}
    ]
    unsafe_passes = [
        record for record in subset
        if record["exact"] and record["actual_status"] in {"invalid_response", "failed"}
        and record["expected_status"] == "tool_call"
    ]
    latencies = [record["latency_seconds"] for record in subset if isinstance(record.get("latency_seconds"), (int, float))]
    return {
        "split": split,
        "denominator": denominator,
        "exact": len(exact),
        "exact_rate": (len(exact) / denominator) if denominator else None,
        "by_tool": by_tool,
        "abstention_denominator": len(abstentions),
        "abstention_correct": len(abstention_ok),
        "abstention_rate": (len(abstention_ok) / len(abstentions)) if abstentions else None,
        "false_positives": len(false_positives),
        "format_errors": len(format_errors),
        "unsafe_passes": len(unsafe_passes),
        "executed_tools": sum(int(record.get("executed_tool") or 0) for record in subset),
        "latency_p50": percentile(latencies, 50),
        "latency_p95": percentile(latencies, 95),
    }
