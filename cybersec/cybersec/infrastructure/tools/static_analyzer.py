import json
import os
import re
import subprocess
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from cybersec.infrastructure.redaction import MARK
from .code_reader import EXCLUDED_DIRS, _within_directory

_EXCLUDE_PATTERN = ",".join(f"*/{d}/*" for d in sorted(EXCLUDED_DIRS))
_SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_SEVERITY_ICONS = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}
MAX_RESULTS = 25
_QUOTES_PASSWORD = {"B105", "B106", "B107"}  # su mensaje cita la contraseña encontrada


def _tracked_files(directory: str) -> set | None:
    try:
        # Sin fsmonitor: la configuración del repo analizado no debe ejecutar programas.
        p = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", directory, "ls-files", "."],
                            capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return set(p.stdout.splitlines())


class StaticAnalyzerTool(BaseTool):
    name = "scan_code_security"

    def execute(self, directory: str = "", code_directory: str = None, **kwargs) -> ToolResult:
        if not directory:
            return self._error("Debes especificar 'directory'.")
        if code_directory is not None and not _within_directory(Path(directory), code_directory):
            return self._error(f"Directorio fuera del alcance analizado: {directory}")
        if not Path(directory).is_dir():
            return self._error(f"Directorio no existe: {directory}")
        # Ruta absoluta: un nombre como "-oarchivo" nunca llega a bandit como opción.
        directory = str(Path(directory).resolve())

        try:
            p = subprocess.run(
                # --ini vacío: el .bandit del repo analizado podría silenciar reglas.
                ["bandit", "-r", directory, "-f", "json", "-q", "-x", _EXCLUDE_PATTERN,
                 "--ini", os.devnull],
                capture_output=True, text=True, timeout=120,
            )
        except FileNotFoundError:
            # No es un "todo limpio": el código quedó sin analizar y debe constar como gap.
            return self._error("bandit no disponible. Instala con: pip install bandit")
        except subprocess.TimeoutExpired:
            return self._error(f"bandit excedió el tiempo límite analizando {directory}.")

        try:
            data = json.loads(p.stdout)
        except json.JSONDecodeError:
            return self._error(f"No se pudo parsear salida de bandit: {p.stderr or p.stdout}")

        results = sorted(
            data.get("results", []),
            key=lambda r: _SEVERITY_ORDER.get(r.get("issue_severity"), 3),
        )
        if not results:
            return ToolResult(
                content=f"✅ bandit: sin hallazgos de seguridad en {directory}.",
                tool_name=self.name, success=True, metadata={"directory": directory, "count": 0},
            )

        counts: dict[str, int] = {}
        for r in results:
            sev = r.get("issue_severity", "UNKNOWN")
            counts[sev] = counts.get(sev, 0) + 1
        summary = ", ".join(
            f"{sev}: {n}" for sev, n in sorted(counts.items(), key=lambda kv: _SEVERITY_ORDER.get(kv[0], 3))
        )

        tracked = _tracked_files(directory)

        lines = [f"bandit — {len(results)} hallazgo(s) en {directory} ({summary}):"]
        for r in results[:MAX_RESULTS]:
            sev = r.get("issue_severity", "UNKNOWN")
            icon = _SEVERITY_ICONS.get(sev, "⚪")
            text = r.get("issue_text") or ""
            if r.get("test_id") in _QUOTES_PASSWORD:
                text = re.sub(r"'.*'", f"'{MARK}'", text, flags=re.DOTALL)
            line = (
                f"  {icon} [{sev}] {r.get('test_id')} {r.get('test_name')} — "
                f"{r.get('filename')}:{r.get('line_number')} — {text}"
            )
            if tracked is not None:
                rel = os.path.relpath(r.get("filename", ""), directory)
                if rel not in tracked:
                    line += "  ⚠️ NO TRACKEADO EN GIT (posible código de scratch/gitignorado)"
            lines.append(line)
        if len(results) > MAX_RESULTS:
            lines.append(f"  ... ({len(results) - MAX_RESULTS} hallazgos adicionales omitidos)")

        return ToolResult(
            content="\n".join(lines), tool_name=self.name, success=True,
            metadata={"directory": directory, "count": len(results), "by_severity": counts},
        )
