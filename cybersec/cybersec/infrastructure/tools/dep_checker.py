import json
import os
import subprocess
import logging
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from .code_reader import EXCLUDED_DIRS

logger = logging.getLogger(__name__)

MAX_MANIFESTS = 10
MAX_DESCRIPTION_CHARS = 300


def _run(cmd: list[str], cwd: str = None, timeout: int = 60) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd)
        return p.returncode, p.stdout
    except FileNotFoundError:
        return -1, ""
    except subprocess.TimeoutExpired:
        return -2, ""


def _find_manifest_files(code_directory: str, matches) -> list[Path]:
    found = []
    for root, dirs, filenames in os.walk(code_directory):
        dirs[:] = [d for d in dirs if d not in EXCLUDED_DIRS]
        for filename in sorted(filenames):
            if matches(filename):
                found.append(Path(root) / filename)
                if len(found) >= MAX_MANIFESTS:
                    return found
    return found


def _format_pip_result(code: int, out: str, scope_note: str) -> str:
    if code == -1:
        return "ℹ️  pip-audit no disponible. Instala con: pip install pip-audit"
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return f"⚠️  No se pudo parsear salida de pip-audit{scope_note}."
    dependencies = data.get("dependencies", [])
    seen = set()
    entries = []
    for pkg in dependencies:
        for v in pkg.get("vulns", []):
            key = (pkg.get("name"), pkg.get("version"), v.get("id"))
            if key in seen:
                continue
            seen.add(key)
            entries.append((pkg, v))
    if not entries:
        return f"✅ pip{scope_note}: Sin vulnerabilidades conocidas."
    lines = [f"pip{scope_note} — vulnerabilidades encontradas:"]
    for pkg, v in entries:
        fix = v.get("fix_versions", ["?"])[0]
        desc = v.get("description", "").strip().replace("\n", " ")
        if len(desc) > MAX_DESCRIPTION_CHARS:
            desc = desc[:MAX_DESCRIPTION_CHARS].rstrip() + "…"
        desc_suffix = f" — {desc}" if desc else ""
        lines.append(f"  ⚠️  {pkg['name']} {pkg['version']}: {v['id']} → fix en {fix}{desc_suffix}")
    return "\n".join(lines)


def _check_pip(code_directory: str = None) -> str:
    if code_directory is None:
        code, out = _run(["pip-audit", "--format", "json"])
        return _format_pip_result(code, out, scope_note="")

    reqs = _find_manifest_files(
        code_directory, lambda f: f.startswith("requirements") and f.endswith(".txt")
    )
    if not reqs:
        return f"ℹ️  pip: no se encontró ningún requirements*.txt en {code_directory}."
    sections = []
    for req in reqs:
        code, out = _run(["pip-audit", "--format", "json", "-r", str(req)])
        sections.append(_format_pip_result(code, out, scope_note=f" ({req})"))
    return "\n\n".join(sections)


def _format_npm_result(code: int, out: str, scope_note: str) -> str:
    if code == -1:
        return "ℹ️  npm no disponible."
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return f"⚠️  No se pudo parsear npm audit{scope_note}."
    meta = data.get("metadata", {}).get("vulnerabilities", {})
    critical, high = meta.get("critical", 0), meta.get("high", 0)
    if critical == 0 and high == 0:
        return f"✅ npm{scope_note}: Sin vulnerabilidades críticas o altas."
    lines = [f"npm{scope_note} — {critical} críticas, {high} altas:"]
    for name, vuln in data.get("vulnerabilities", {}).items():
        via = vuln.get("via", [{}])
        first_via = via[0] if isinstance(via[0], dict) else {}
        cve = first_via.get("cve", "")
        title = first_via.get("title", "")
        title_suffix = f" — {title}" if title else ""
        lines.append(f"  ⚠️  {name} [{vuln.get('severity')}] {cve}{title_suffix}")
    return "\n".join(lines)


def _check_npm(code_directory: str = None) -> str:
    if code_directory is None:
        code, out = _run(["npm", "audit", "--json"], timeout=30)
        return _format_npm_result(code, out, scope_note="")

    manifests = _find_manifest_files(code_directory, lambda f: f == "package.json")
    project_dirs = sorted({m.parent for m in manifests})
    if not project_dirs:
        return f"ℹ️  npm: no se encontró ningún package.json en {code_directory}."
    sections = []
    for project_dir in project_dirs:
        code, out = _run(["npm", "audit", "--json"], cwd=str(project_dir), timeout=30)
        sections.append(_format_npm_result(code, out, scope_note=f" ({project_dir})"))
    return "\n\n".join(sections)


class DependencyCheckerTool(BaseTool):
    name = "check_dependencies"

    def execute(self, package_managers: list[str] = None, code_directory: str = None, **kwargs) -> ToolResult:
        managers = package_managers or ["pip", "npm"]
        sections = []
        if "pip" in managers:
            sections.append(_check_pip(code_directory))
        if "npm" in managers:
            sections.append(_check_npm(code_directory))
        content = "\n\n".join(sections) if sections else "Sin gestores de paquetes configurados."
        return ToolResult(content=content, tool_name=self.name, success=True, metadata={"managers": managers})
