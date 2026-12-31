"""Fase 2b: reúne evidencia de cada parche propuesto para que decida una persona.

Trabaja sobre una copia sin lo que git ignora. Nunca aplica nada al proyecto.
"""
import hashlib
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from cybersec.application.patch_validation import (
    Check,
    CheckOutcome,
    PatchValidation,
    StepResult,
    validate_patch,
)
from cybersec.domain.entities import Finding
from cybersec.infrastructure.bandit_scan import scan_python
from cybersec.infrastructure.redaction import _is_env_file
from cybersec.infrastructure.tools.code_reader import EXCLUDED_DIRS
from cybersec.infrastructure.tools.osv_advisory import OsvManifestAdvisoryTool


def _git_files(source: Path, *options: str) -> list[str]:
    listed = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(source), "ls-files", "-z", *options],
                            check=False, capture_output=True, timeout=30)
    if listed.returncode != 0:
        return []
    return [n.decode("utf-8", "surrogateescape") for n in listed.stdout.split(b"\0") if n]


def stage_project(source: Path, destination: Path) -> None:
    """Copia lo versionado y lo nuevo; deja fuera lo ignorado por git (venv...) y los .env sin versionar."""
    source = Path(source).resolve()
    tracked = _git_files(source, "--cached")
    names = tracked + [n for n in _git_files(source, "--others", "--exclude-standard") if not _is_env_file(Path(n))]
    if not tracked:
        shutil.copytree(source, destination, symlinks=True,
                        ignore=shutil.ignore_patterns(*EXCLUDED_DIRS, ".env*", "*.env"))
        return
    destination.mkdir(parents=True)
    for name in names:
        origin, target = source / name, destination / name
        if origin.is_symlink() or origin.is_file():  # un submódulo o un archivo borrado no se copian
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(origin, target, follow_symlinks=False)


class _Rescan:
    """Repite la herramienta que ve el hallazgo: primero sin el parche y luego con él."""

    def __init__(self, finding: Finding, target: str, osv, cache: dict):
        self._text = f"{finding.title}\n{finding.evidence}\n{finding.recommendation}"
        self._target, self._osv, self._cache = target, osv, cache
        self._before: Counter | None = None
        self._minor: set[str] = set()  # reglas que solo dan avisos leves

    def __call__(self, root: Path) -> CheckOutcome:
        path = root / self._target
        if path.suffix == ".py":
            now, wanted = self._bandit(root)
        elif re.fullmatch(r"requirements.*\.txt", path.name):
            now, wanted = self._advisories(root)
        else:
            raise RuntimeError(f"no hay una herramienta que pueda comprobar {path.name}; revísalo a mano")
        silenced = path.read_text(errors="replace").count("nosec")
        if self._before is None:
            self._before, self._wanted, self._silenced = now, wanted, silenced
            return CheckOutcome(not wanted, "detectado: " + ", ".join(sorted(wanted)))
        if silenced > self._silenced:
            return CheckOutcome(False, "el parche silencia el aviso con nosec en vez de corregirlo")
        still = sorted(k for k in self._wanted if now[k] >= self._before[k])
        added = {k for k in now if now[k] > self._before[k]}
        # La corrección habitual de shell=True deja el aviso leve B603: se muestra, pero no bloquea.
        new, minor = sorted(added - self._minor), sorted(added & self._minor)
        detail = [f"sigue presente: {', '.join(still)}"] if still else [f"ya no aparece: {', '.join(sorted(self._wanted))}"]
        left = sorted(k for k in self._wanted if now[k] and k not in still)
        detail += [f"quedan otros casos en el archivo: {', '.join(left)}"] if left else []
        detail += [f"problemas nuevos: {', '.join(new)}"] if new else []
        detail += [f"avisos leves nuevos: {', '.join(minor)}"] if minor else []
        return CheckOutcome(not still and not new, "; ".join(detail))

    def _bandit(self, root: Path) -> tuple[Counter, set[str]]:
        found, failed = scan_python(root, [self._target])
        if failed:
            raise RuntimeError(next(iter(failed.values())))
        ids = set(re.findall(r"\bB\d{3}\b", self._text))
        lines = {int(n) for n in re.findall(rf"{re.escape(Path(self._target).name)}:(\d+)", self._text)}
        rules = [(r["title"].split()[0], r["line"]) for r in found]
        self._minor = ({r["title"].split()[0] for r in found}
                       - {r["title"].split()[0] for r in found if r["severity"] != "Low"})
        return Counter(rule for rule, _ in rules), {
            rule for rule, line in rules if (rule in ids if ids else line in lines)}

    def _advisories(self, root: Path) -> tuple[Counter, set[str]]:
        path = root / self._target
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest not in self._cache:
            self._cache[digest] = self._osv.execute(manifest_path=str(path), code_directory=str(root))
        result = self._cache[digest]
        packages = result.metadata.get("queried_packages", [])
        if not result.success or not all(p["success"] for p in packages):
            del self._cache[digest]
            raise RuntimeError("no se pudieron consultar todos los avisos de seguridad")
        skipped = len(result.metadata.get("skipped_lines", []))
        if self._before is None:
            self._skipped = skipped
        elif skipped > self._skipped:
            raise RuntimeError("el parche deja una versión sin fijar y no se puede comprobar")
        by_id, by_name, now = set(), set(), Counter()
        for package in packages:
            for advisory in package["advisories"]:
                key = f"{package['package']} {advisory['id']}"
                now[key] += 1
                if any(i and i in self._text for i in (advisory["id"], *advisory.get("aliases", []))):
                    by_id.add(key)
                if re.search(rf"(?i)(?<![\w.-]){re.escape(package['package'])}(?![\w-])", self._text):
                    by_name.add(key)
        return now, by_id or by_name


class PatchVerifier:
    def __init__(self, code_directory: str, run_tests: Check, osv=None,
                 on_progress: Callable[[str], None] = lambda message: None):
        self._root, self._run_tests = Path(code_directory).resolve(), run_tests
        self._osv, self._notify = osv or OsvManifestAdvisoryTool(), on_progress

    def verify_all(self, findings: list[Finding]) -> None:
        """Deja en cada hallazgo con parche su `validation`."""
        proposed = [f for f in findings if f.patch_status == "proposed"]
        if not proposed:
            return
        with tempfile.TemporaryDirectory(prefix="batial-validar-") as tmp:
            stage, work, cache = Path(tmp) / "proyecto", Path(tmp) / "copias", {}
            work.mkdir()
            try:
                stage_project(self._root, stage)
            except (OSError, shutil.Error, subprocess.SubprocessError) as exc:
                for finding in proposed:
                    finding.validation = PatchValidation(StepResult("error", f"no se pudo copiar el proyecto: {exc}"))
                return
            self._notify("Ejecutando las pruebas sin parches...")
            run_tests = self._tests_with_baseline(stage)
            for finding in proposed:
                self._notify(f"Validando el parche de {finding.id}...")
                target = (self._root / finding.file_path).resolve()
                relative = target.relative_to(self._root).as_posix() if target.is_relative_to(self._root) else ""
                finding.validation = validate_patch(
                    stage, finding.patch_diff, allowed_files=[relative], work_dir=work,
                    run_tests=run_tests, rescan=_Rescan(finding, relative, self._osv, cache))

    def _tests_with_baseline(self, stage: Path) -> Check:
        """Si las pruebas ya fallan sin parches, su resultado no dice nada de ninguno."""
        try:
            baseline = self._run_tests(stage)
            problem = None if baseline.ok else f"las pruebas ya fallan sin el parche: {baseline.output[-1000:]}"
        except Exception as exc:  # noqa: BLE001 - se informa en cada parche
            problem = f"no se pudieron ejecutar las pruebas sin el parche: {exc}"

        def run(path: Path) -> CheckOutcome:
            if problem:
                raise RuntimeError(problem)
            return self._run_tests(path)
        return run
