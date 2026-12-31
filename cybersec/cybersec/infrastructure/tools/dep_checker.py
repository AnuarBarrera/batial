import json
import os
import shutil
import subprocess
import tempfile
import logging
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from .code_reader import EXCLUDED_DIRS, _within_directory
from .osv_advisory import OsvManifestAdvisoryTool

logger = logging.getLogger(__name__)

MAX_MANIFESTS = 10
MAX_DESCRIPTION_CHARS = 300
NPM_LOCKS = ("npm-shrinkwrap.json", "package-lock.json")
# npm no recibe el resto del entorno: ahí suelen estar las credenciales.
NPM_ENV = ("PATH", "HOME", "LANG", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
           "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS")


def _run(cmd: list[str], cwd: str = None, timeout: int = 60, env: dict = None) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd, env=env)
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


def _format_osv_result(result: ToolResult, path: Path) -> str:
    meta = result.metadata or {}
    if "queried" not in meta:
        return f"⚠️  pip ({path}): no se pudo revisar: {result.content}"
    lines = []
    for pkg in meta.get("queried_packages", []):
        for adv in pkg["advisories"]:
            ids = ", ".join(dict.fromkeys([adv["id"], *(a for a in adv["aliases"] if a.startswith("CVE-"))]))
            desc = adv["summary"][:MAX_DESCRIPTION_CHARS]
            ranges = "; ".join(adv["affected_ranges"][:3])
            lines.append(f"  ⚠️  {pkg['package']} {pkg['version']}: {ids}"
                         + (f" → {ranges}" if ranges else "") + (f" — {desc}" if desc else ""))
    notes = []
    if meta["skipped_lines"]:
        notes.append(f"Cobertura parcial: líneas sin versión exacta, no revisadas: {meta['skipped_lines']}.")
    if not result.success:
        failed = meta.get("declared", 0) - meta.get("successful_queries", 0)
        notes.append(f"Cobertura parcial: OSV.dev no respondió para {failed} paquete(s); no se puede concluir.")
    if lines:
        head = f"pip ({path}) — vulnerabilidades encontradas (OSV.dev):"
    elif notes:
        head = f"ℹ️  pip ({path}): OSV.dev no devolvió avisos para lo que se pudo revisar."
    else:
        head = f"✅ pip ({path}): Sin vulnerabilidades conocidas en las versiones declaradas."
    notes.append("No incluye dependencias indirectas que no estén en el archivo.")
    return "\n".join([head, *lines, *(f"  {n}" for n in notes)])


def _check_pip(code_directory: str = None) -> tuple[str, bool]:
    """Texto y si se pudo consultar todo."""
    if code_directory is None:
        # Entorno ya instalado: aquí pip-audit no resuelve ni construye paquetes.
        code, out = _run(["pip-audit", "--format", "json"])
        return _format_pip_result(code, out, scope_note=""), True

    reqs = _find_manifest_files(
        code_directory, lambda f: f.startswith("requirements") and f.endswith(".txt")
    )
    if not reqs:
        return f"ℹ️  pip: no se encontró ningún requirements*.txt en {code_directory}.", True
    # `pip-audit -r` equivale a instalar: puede ejecutar código de los paquetes del
    # manifiesto. En un repo sin revisar solo se consultan por HTTP las versiones declaradas.
    sections, complete = [], True
    for req in reqs:
        result = OsvManifestAdvisoryTool().execute(manifest_path=str(req), code_directory=code_directory)
        sections.append(_format_osv_result(result, req))
        complete = complete and result.success
        if not result.success and (result.metadata or {}).get("successful_queries") == 0:
            sections.append("⚠️  OSV.dev no responde: los demás manifiestos no se revisaron.")
            break
    return "\n\n".join(sections), complete


def _format_npm_result(code: int, out: str, scope_note: str) -> tuple[str, bool]:
    if code == -1:
        return "ℹ️  npm no disponible.", False
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return f"⚠️  No se pudo parsear npm audit{scope_note}.", False
    meta = data.get("metadata", {}).get("vulnerabilities")
    if meta is None:
        error = data.get("error") or {}
        return f"⚠️  npm audit no terminó{scope_note}: {error.get('code', 'error')}. No se puede concluir.", False
    critical, high = meta.get("critical", 0), meta.get("high", 0)
    if critical == 0 and high == 0:
        return f"✅ npm{scope_note}: Sin vulnerabilidades críticas o altas.", True
    lines = [f"npm{scope_note} — {critical} críticas, {high} altas:"]
    for name, vuln in data.get("vulnerabilities", {}).items():
        via = vuln.get("via", [{}])
        first_via = via[0] if isinstance(via[0], dict) else {}
        cve = first_via.get("cve", "")
        title = first_via.get("title", "")
        title_suffix = f" — {title}" if title else ""
        lines.append(f"  ⚠️  {name} [{vuln.get('severity')}] {cve}{title_suffix}")
    return "\n".join(lines), True


def _check_npm(code_directory: str = None) -> tuple[str, bool]:
    if code_directory is None:
        return "ℹ️  npm: requiere --code-dir.", True

    manifests = _find_manifest_files(code_directory, lambda f: f == "package.json")
    project_dirs = sorted({m.parent for m in manifests})
    if not project_dirs:
        return f"ℹ️  npm: no se encontró ningún package.json en {code_directory}.", True
    results = [_audit_npm_project(d, code_directory) for d in project_dirs]
    return "\n\n".join(text for text, _ in results), all(ok for _, ok in results)


def _audit_npm_project(project_dir: Path, code_directory: str) -> tuple[str, bool]:
    """Audita una copia del manifiesto: junto al original, npm obedecería al .npmrc del repo."""
    def usable(name: str) -> bool:
        path = project_dir / name
        return path.is_file() and _within_directory(path, code_directory)

    lock = next((name for name in NPM_LOCKS if usable(name)), None)
    if lock is None or not usable("package.json"):
        return f"⚠️  npm ({project_dir}): no se revisó; falta un {NPM_LOCKS[-1]} dentro del repo.", False
    env = {k: os.environ[k] for k in NPM_ENV if k in os.environ}
    with tempfile.TemporaryDirectory(prefix="batial-npm-") as tmp:
        for name in ("package.json", lock):
            shutil.copyfile(project_dir / name, Path(tmp) / name)
        code, out = _run(["npm", "audit", "--json"], cwd=tmp, timeout=30, env=env)
    return _format_npm_result(code, out, scope_note=f" ({project_dir})")


class DependencyCheckerTool(BaseTool):
    name = "check_dependencies"

    def execute(self, package_managers: list[str] = None, code_directory: str = None, **kwargs) -> ToolResult:
        managers = package_managers or ["pip", "npm"]
        sections, complete = [], True
        if "pip" in managers:
            text, complete = _check_pip(code_directory)
            sections.append(text)
        if "npm" in managers:
            text, npm_complete = _check_npm(code_directory)
            sections.append(text)
            complete = complete and npm_complete
        content = "\n\n".join(sections) if sections else "Sin gestores de paquetes configurados."
        return ToolResult(content=content, tool_name=self.name, success=complete, metadata={"managers": managers})
