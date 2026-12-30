import re
import logging
from collections import defaultdict
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from cybersec.infrastructure.redaction import redact_log_line

logger = logging.getLogger(__name__)

_FAILED_SSH = re.compile(r"Failed password for .+ from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
_NGINX_5XX = re.compile(r'" [5]\d{2} ')
_SUDO = re.compile(r"sudo:.*COMMAND=")
BRUTE_THRESHOLD = 10
MAX_LINE_CHARS = 8192  # una línea más larga se lee por tramos
MAX_IPS = 10_000  # IP distintas que se cuentan por separado
SHOWN_IPS = 20
SHOWN_5XX = 10
SHOWN_SUDO = 5


def _read_pieces(path: str):
    """Recorre el log sin cargarlo entero; True marca el final de cada línea."""
    with open(path, errors="replace") as log:
        piece = log.readline(MAX_LINE_CHARS)
        while piece:
            following = log.readline(MAX_LINE_CHARS)
            yield piece, piece.endswith("\n") or not following
            piece = following


class LogAnalyzerTool(BaseTool):
    name = "analyze_logs"

    def execute(self, log_files: list[str] = None, **kwargs) -> ToolResult:
        if not log_files:
            return self._error("No se proporcionaron archivos de log.")

        # Una tubería o un dispositivo podría no terminar nunca.
        found = [p for p in log_files if Path(p).is_file()]
        skipped = [p for p in log_files if p not in found]
        if not found:
            return self._error(f"Archivos no encontrados o no regulares: {log_files}")

        failed: defaultdict[str, int] = defaultdict(int)
        uncounted = 0  # intentos de IP que ya no cabían en failed
        errors_5xx: list[str] = []  # solo las que se muestran
        errors_5xx_count = 0
        sudo_events: list[str] = []
        total_lines = 0
        unread: list[tuple[str, str]] = []

        for path in found:
            try:
                for line, is_line_end in _read_pieces(path):
                    total_lines += is_line_end
                    m = _FAILED_SSH.search(line)
                    if m and (m.group(1) in failed or len(failed) < MAX_IPS):
                        failed[m.group(1)] += 1
                    elif m:
                        uncounted += 1
                    if _NGINX_5XX.search(line):
                        errors_5xx_count += 1
                        if len(errors_5xx) < SHOWN_5XX:
                            errors_5xx.append(redact_log_line(line.strip()))
                    if _SUDO.search(line) and len(sudo_events) < SHOWN_SUDO:
                        sudo_events.append(redact_log_line(line.strip()))
            except OSError as e:
                logger.warning(f"No se pudo leer {path}: {e}")
                unread.append((path, e.strerror or type(e).__name__))

        if len(unread) == len(found):
            return self._error("No se pudo leer ningún log: " + "; ".join(f"{p} ({why})" for p, why in unread))

        findings = [f"⚠️  No se analizó {p}: no existe o no es un archivo regular" for p in skipped]
        findings += [f"⚠️  No se pudo leer completo {p}: {why}" for p, why in unread]
        brute_ips = []
        for n, (ip, count) in enumerate(sorted(failed.items(), key=lambda x: -x[1])):
            is_brute = count > BRUTE_THRESHOLD
            if is_brute:
                brute_ips.append(ip)
            if n < SHOWN_IPS:
                findings.append(f"⚠️  Brute force SSH desde {ip}: {count} intentos fallidos" if is_brute
                                else f"ℹ️  Intentos SSH fallidos desde {ip}: {count}")
        if len(failed) > SHOWN_IPS:
            findings.append(f"⚠️  Hay {len(failed) - SHOWN_IPS} IP más con intentos SSH fallidos; "
                            f"{len(brute_ips)} en total superan el umbral de fuerza bruta")
        if uncounted:
            findings.append(f"⚠️  Se alcanzó el límite de {MAX_IPS} IP: {uncounted} intentos de otras IP "
                            "no se contaron por separado")

        for line in errors_5xx:
            findings.append(f"⚠️  Error HTTP 5xx: {line[:120]}")

        for line in sudo_events:
            findings.append(f"ℹ️  Evento sudo: {line[:120]}")

        content = (
            f"✅ Análisis completado. {total_lines} líneas. Sin anomalías."
            if not findings
            else f"Análisis de logs ({total_lines} líneas, {len(found)} archivos):\n\n" + "\n".join(findings)
        )
        return ToolResult(
            content=content, tool_name=self.name, success=True,
            metadata={
                "lines_processed": total_lines,
                "brute_force_ips": brute_ips,
                "errors_5xx_count": errors_5xx_count,
            },
        )
