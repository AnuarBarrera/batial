import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from cybersec.infrastructure.redaction import redact_bandit
from .code_reader import EXCLUDED_DIRS, _within_directory

BATCH = 200  # archivos por llamada
_SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_SEVERITY_ICONS = {"HIGH": "🔴", "MEDIUM": "🟠", "LOW": "🟡"}
MAX_GROUPS = 200  # una línea por regla y archivo
MAX_LINES_PER_GROUP = 12


def _is_test(path: str) -> bool:
    parts = Path(path).parts
    return "tests" in parts or "test" in parts or parts[-1:] != () and parts[-1].startswith("test_")


def _grouped(results: list[dict], directory: str) -> list[list[dict]]:
    """Agrupa por regla y archivo: 80 avisos iguales de una prueba no deben tapar los demás."""
    groups: dict[tuple, list[dict]] = {}
    for r in results:
        groups.setdefault((r.get("issue_severity"), r.get("test_id"), r.get("filename")), []).append(r)
    return sorted(groups.values(), key=lambda g: (
        _SEVERITY_ORDER.get(g[0].get("issue_severity"), 3),
        _is_test(os.path.relpath(g[0].get("filename") or ".", directory))))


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


def _python_files(directory: str) -> list[str]:
    """Solo archivos normales: un enlace saldría de la carpeta y una tubería bloquearía a bandit."""
    found = []
    for root, dirs, names in os.walk(directory):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
        for name in sorted(names):
            path = os.path.join(root, name)
            try:
                if name.endswith((".py", ".pyw")) and stat.S_ISREG(os.lstat(path).st_mode):
                    found.append(path)
            except OSError:
                continue
    return found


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

        files, found = _python_files(directory), []
        for start in range(0, len(files), BATCH):
            try:
                p = subprocess.run(
                    # -I y cwd=/ evitan importar módulos del repo analizado; --ini vacío, que su .bandit silencie reglas.
                    [sys.executable, "-I", "-m", "bandit", "-f", "json", "-q", "--ini", os.devnull,
                     *files[start:start + BATCH]],
                    capture_output=True, text=True, timeout=120, cwd="/",
                )
            except FileNotFoundError:
                # No es un "todo limpio": el código quedó sin analizar y debe constar como gap.
                return self._error("bandit no disponible. Instala con: pip install bandit")
            except subprocess.TimeoutExpired:
                return self._error(f"bandit excedió el tiempo límite analizando {directory}.")
            try:
                found += json.loads(p.stdout).get("results", [])
            except json.JSONDecodeError:
                return self._error(f"No se pudo parsear salida de bandit: {p.stderr or p.stdout}")

        results = sorted(
            found,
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
        groups = _grouped(results, directory)
        for group in groups[:MAX_GROUPS]:
            r = group[0]
            where = ", ".join(str(g.get("line_number")) for g in group[:MAX_LINES_PER_GROUP])
            if len(group) > MAX_LINES_PER_GROUP:
                where += f" (+{len(group) - MAX_LINES_PER_GROUP} más)"
            sev = r.get("issue_severity", "UNKNOWN")
            icon = _SEVERITY_ICONS.get(sev, "⚪")
            text = redact_bandit(r.get("test_id"), r.get("issue_text") or "")
            line = (
                f"  {icon} [{sev}] {r.get('test_id')} {r.get('test_name')} — "
                f"{r.get('filename')}:{where} — {text}"
            )
            if tracked is not None:
                rel = os.path.relpath(r.get("filename", ""), directory)
                if rel not in tracked:
                    line += "  ⚠️ NO TRACKEADO EN GIT (posible código de scratch/gitignorado)"
            lines.append(line)
        omitted: dict[str, int] = {}
        for group in groups[MAX_GROUPS:]:
            sev = group[0].get("issue_severity", "UNKNOWN")
            omitted[sev] = omitted.get(sev, 0) + len(group)
        if omitted:
            detail = ", ".join(f"{sev}: {n}" for sev, n in omitted.items())
            lines.append(f"  ... hallazgos omitidos por espacio ({detail}); analiza una subcarpeta para verlos.")

        return ToolResult(
            content="\n".join(lines), tool_name=self.name, success=True,
            metadata={"directory": directory, "count": len(results), "by_severity": counts},
        )
