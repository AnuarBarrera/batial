import json
import logging
import re
from datetime import datetime
from cybersec.domain.entities import Finding, ScanScope, SecurityReport
from cybersec.infrastructure.redaction import redact

logger = logging.getLogger(__name__)

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low"]

_NEXT_STEPS_HEADER_RE = re.compile(r"^[#>\s*]*pr[oó]ximos\s+pasos[:\s*]*$", re.IGNORECASE | re.MULTILINE)
_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+(.+)$")
_FINDINGS_HEADER_RE = re.compile(r"^[#>\s*]*hallazgos_json[:\s*]*$", re.IGNORECASE | re.MULTILINE)
_JSON_BLOCK_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)

_SEVERITY_ALIASES = {
    "critical": "Critical", "crítica": "Critical", "critica": "Critical",
    "high": "High", "alta": "High",
    "medium": "Medium", "media": "Medium",
    "low": "Low", "baja": "Low", "informativo": "Low", "informational": "Low", "info": "Low",
}


def _extract_next_steps(text: str) -> tuple[str, list[str]]:
    """Separa una sección "PRÓXIMOS PASOS:" del texto del agente.

    Devuelve el texto restante (sin esa sección) y la lista de pasos
    extraídos de sus ítems numerados o con viñetas.
    """
    match = _NEXT_STEPS_HEADER_RE.search(text)
    if not match:
        logger.warning("Sección 'PRÓXIMOS PASOS:' no encontrada en la respuesta del LLM")
        logger.debug("Texto recibido:\n%s", text)
        return text, []
    main_text = text[:match.start()].rstrip()
    section = text[match.end():]
    steps = [m.group(1).strip() for line in section.splitlines() if (m := _LIST_ITEM_RE.match(line))]
    return main_text, steps


def _normalize_severity(severity: str) -> str:
    return _SEVERITY_ALIASES.get(severity.strip().lower(), severity if severity in SEVERITY_ORDER else "Low")


def _extract_findings(text: str) -> tuple[str, list[Finding]]:
    """Separa una sección "HALLAZGOS_JSON:" con un bloque ```json del texto del agente.

    Devuelve el texto restante (sin esa sección) y los Finding parseados.
    """
    match = _FINDINGS_HEADER_RE.search(text)
    if not match:
        logger.warning("Sección 'HALLAZGOS_JSON:' no encontrada en la respuesta del LLM")
        logger.debug("Texto recibido:\n%s", text)
        return text, []
    json_match = _JSON_BLOCK_RE.search(text[match.end():])
    if not json_match:
        logger.warning("Sección 'HALLAZGOS_JSON:' presente pero sin bloque ```json```")
        logger.debug("Contenido de la sección:\n%s", text[match.end():])
        return text, []
    try:
        data = json.loads(json_match.group(1))
    except json.JSONDecodeError as e:
        logger.error("JSON inválido en HALLAZGOS_JSON: %s", e)
        logger.debug("Texto problemático:\n%s", json_match.group(1))
        return text, []
    if isinstance(data, dict):
        data = data.get("findings", [])
    if not isinstance(data, list):
        return text, []

    main_text = text[:match.start()].rstrip()
    findings = [
        Finding(
            id=f"F{i:03d}",
            title=item.get("title", ""),
            severity=_normalize_severity(str(item.get("severity", "Low"))),
            evidence=item.get("evidence", ""),
            recommendation=item.get("recommendation", ""),
            status=item.get("status", ""),
            accepted_reason=item.get("accepted_reason", ""),
            file_path=item.get("file_path", ""),
        )
        for i, item in enumerate(data, 1)
        if isinstance(item, dict)
    ]
    return main_text, findings


_STEP_TEXT = {"passed": "correcto", "failed": "falla", "rejected": "rechazado por seguridad",
              "error": "no se pudo comprobar", "not_run": "no se ejecutó"}


def _format_validation(finding: Finding) -> list[str]:
    """Evidencia del sandbox. La decisión de aplicar el parche es de una persona."""
    v = finding.validation
    if v is None:
        return []
    lines = ["  Validación en sandbox: " + ("VERIFICADO, listo para tu revisión" if v.resolved else "NO VERIFICADO")]
    for label, step in (("Aplicación", v.application), ("Pruebas", v.tests), ("Re-escaneo", v.rescan)):
        lines.append(f"    {label}: {_STEP_TEXT[step.status]}")
        # El final de la salida es donde las pruebas resumen; puede imprimir secretos.
        detail = redact("x", step.detail).strip()[-600:]
        lines += [f"      {line}" for line in detail.splitlines()]
    if not v.original_intact:
        lines.append("    ATENCIÓN: la copia de trabajo cambió durante la validación")
    if finding.rollback_path:
        lines.append(f"    Para deshacerlo: {finding.rollback_path}")
    return [*lines, ""]


def format_report_text(report: SecurityReport, patch_paths: dict[str, str] | None = None) -> str:
    now = report.generated_at or datetime.now()
    host = report.scope.target_host if report.scope else "desconocido"
    s = report.summary()

    lines = [
        "=" * 60,
        f"REPORTE DE SEGURIDAD — {now.strftime('%Y-%m-%d %H:%M')} — {host}",
        "=" * 60,
        "",
        "RESUMEN EJECUTIVO",
        f"  Total hallazgos: {s['total']} (Critical: {s['Critical']}, High: {s['High']}, Medium: {s['Medium']}, Low: {s['Low']})",
        "",
    ]

    def _sort_key(f: Finding) -> int:
        return SEVERITY_ORDER.index(f.severity) if f.severity in SEVERITY_ORDER else 99

    active = sorted([f for f in report.findings if f.status != "accepted"], key=_sort_key)
    accepted = sorted([f for f in report.findings if f.status == "accepted"], key=_sort_key)

    if active:
        lines += ["HALLAZGOS", "-" * 40]
        for f in active:
            lines += [
                f"  [{f.id}] {f.title}",
                f"  Severidad: {f.severity}",
                f"  Evidencia: {f.evidence}",
                f"  Recomendación: {f.recommendation}",
                "",
            ]

    proposed_patches = [f for f in active if f.patch_status == "proposed"]
    if proposed_patches:
        lines += ["PARCHES PROPUESTOS", "-" * 40]
        for f in proposed_patches:
            patch_path = (patch_paths or {}).get(f.id, "(no guardado en disco)")
            lines += [
                f"  [{f.id}] {f.title}",
                f"  Archivo: {f.file_path}",
                f"  Guardado en: {patch_path}",
                "",
                f"  Explicación: {f.patch_explanation}",
                "",
                *_format_validation(f),
                f.patch_preview or f.patch_diff,
                "",
            ]

    if report.analysis_text:
        lines += ["ANÁLISIS DEL AGENTE", "-" * 40, report.analysis_text, ""]

    urgent = [f for f in active if f.severity in ("Critical", "High")]
    lines += ["PRÓXIMOS PASOS", "-" * 40]
    if report.next_steps:
        for i, step in enumerate(report.next_steps, 1):
            lines.append(f"  {i}. {step}")
    elif urgent:
        for i, f in enumerate(urgent, 1):
            lines.append(f"  {i}. [{f.severity}] {f.recommendation}")
    else:
        lines.append("  Sin hallazgos críticos o altos que requieran acción inmediata.")

    if accepted:
        lines += ["", "HALLAZGOS ACEPTADOS", "-" * 40]
        lines.append("  (Revisados y aprobados formalmente — excluidos de próximos pasos)")
        lines.append("")
        for f in accepted:
            reason = f.accepted_reason or "sin razón registrada"
            lines += [
                f"  [{f.id}] {f.title}  [{f.severity}]",
                f"  Razón: {reason}",
                "",
            ]

    lines += ["", "=" * 60]
    return "\n".join(lines)


def _normalized(text) -> str:
    return " ".join(re.findall(r"\w+", str(text or "").lower()))


_COMMON_WORDS = {"acept", "archi", "codig", "códig", "segur", "vulne", "hallaz", "halla", "sever", "criti", "críti",
                 "mediu", "high", "posib", "para", "como", "sobre", "desde", "esta", "este", "solo", "datos", "valor"}


def _topics(text: str) -> set[str]:
    """Palabras que dicen de qué trata un texto, sin distinguir singular y plural."""
    return {w[:5] for w in _normalized(text).split() if len(w) >= 4 or w.isdigit() and len(w) >= 2} - _COMMON_WORDS


def _entries(exceptions: str) -> list[str]:
    """Cada excepción por separado (viñeta, fila o párrafo), junto con su título."""
    entries, heading, fresh = [], "", True
    for line in exceptions.splitlines():
        if line.lstrip().startswith("#"):
            heading, fresh = line, True
        elif not line.strip():
            fresh = True
        elif fresh or re.match(r"\s*(?:[-*+|]\s|\d+[.)]\s)", line):
            entries.append(f"{heading}\n{line}")
            fresh = False
        else:
            entries[-1] += f"\n{line}"
    return entries


def _verify_accepted(findings: list[Finding], exceptions: str) -> None:
    """"accepted" solo vale si una misma excepción contiene su razón y trata de lo mismo; el modelo no decide."""
    entries = [(_normalized(e), _topics(e)) for e in _entries(exceptions)]
    for f in findings:
        reason = _normalized(f.accepted_reason)
        if f.status == "accepted" and len(reason) >= 10 and any(
                reason in text and topics & _topics(f"{f.title} {f.file_path}") for text, topics in entries):
            continue
        if f.status == "accepted":
            logger.warning("%s sigue activo: su aceptación no coincide con el archivo de excepciones", f.id)
        f.status, f.accepted_reason = "", ""


class ReportGenerator:
    def from_agent_output(self, agent_text: str, scope: ScanScope, exceptions: str = "") -> SecurityReport:
        main_text, next_steps = _extract_next_steps(agent_text)
        main_text, findings = _extract_findings(main_text)
        _verify_accepted(findings, exceptions)
        return SecurityReport(
            findings=findings,
            scope=scope,
            generated_at=datetime.now(),
            analysis_text=main_text,
            next_steps=next_steps,
        )
