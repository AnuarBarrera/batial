"""Valida un parche en copias desechables y reúne la evidencia para que decida una persona.

Orquesta aplicar, probar y volver a escanear. No ejecuta código del proyecto:
los tests y el re-scan son callbacks de quien llama, que también responde de
aislarlos. `resolved` nunca aplica ni aprueba nada sobre el proyecto original.
"""

import difflib
import hashlib
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from cybersec.application.patcher import _only_touches

_MAX_DETAIL = 4000
_GIT_TIMEOUT = 30


@dataclass(frozen=True)
class CheckOutcome:
    """Lo que devuelve un callback: `ok` es tests en verde, o hallazgo ausente en el re-scan."""

    ok: bool
    output: str = ""


@dataclass(frozen=True)
class StepResult:
    # rejected: no se intentó por inseguro; error: no se pudo saber el resultado
    status: Literal["passed", "failed", "rejected", "error", "not_run"] = "not_run"
    detail: str = ""


@dataclass(frozen=True)
class PatchValidation:
    application: StepResult
    tests: StepResult = StepResult()
    rescan: StepResult = StepResult()
    target: str = ""
    patch_diff: str = ""  # el diff aplicado: normalizado y con los saltos de línea del archivo
    rollback_diff: str = ""
    sha256_before: str = ""
    sha256_after: str = ""
    original_intact: bool = True

    @property
    def resolved(self) -> bool:
        steps = (self.application, self.tests, self.rescan)
        return self.original_intact and all(step.status == "passed" for step in steps)


class _Rejected(Exception):
    """La propuesta no es segura; se detecta antes de escribir nada."""


class _ApplyFailed(Exception):
    """El parche es admisible, pero no se aplica o no se puede deshacer."""


Check = Callable[[Path], CheckOutcome]


def validate_patch(project_dir: str | Path, diff: str, *, allowed_files: Iterable[str],
                   work_dir: str | Path, run_tests: Check, rescan: Check) -> PatchValidation:
    """Prueba `diff` en copias bajo `work_dir`, que se borran al terminar.

    `rescan` se llama primero sin el parche: si ahí no ve el hallazgo, su
    ausencia posterior no demuestra nada.
    """
    root, work = Path(project_dir).resolve(), Path(work_dir).resolve()
    try:
        if work.is_relative_to(root):
            raise _Rejected("work_dir no puede estar dentro del proyecto")
        before = _snapshot(root)
        target, patch = _authorize(diff, list(allowed_files), before)
    except (_Rejected, OSError) as exc:
        return PatchValidation(StepResult("rejected", str(exc)))

    evidence = {"target": target, "patch_diff": patch, "sha256_before": before[target]}
    with tempfile.TemporaryDirectory(dir=work, prefix="batial-parche-") as tmp:
        patched, scanned, unpatched = (Path(tmp) / n for n in ("tests", "rescan", "sin-parche"))
        try:
            _copy(root, patched)
            if _snapshot(patched) != before:
                raise _ApplyFailed("el proyecto cambió mientras se copiaba")
            original = (patched / target).read_bytes()
            patch = evidence["patch_diff"] = _match_line_endings(patch, original)
            _git_apply(patch, patched)
            after = _snapshot(patched)
            if {p for p in before.keys() | after.keys() if before.get(p) != after.get(p)} != {target}:
                raise _ApplyFailed(f"el parche no modifica exactamente {target}")
            rollback = _reverse_diff(target, original, (patched / target).read_bytes())

            _copy(patched, scanned)
            _copy(patched, unpatched)
            _git_apply(rollback, unpatched)
            if _snapshot(unpatched) != before:
                raise _ApplyFailed("el diff de rollback no restaura el original")
        except (_ApplyFailed, _Rejected, OSError, shutil.Error, subprocess.SubprocessError) as exc:
            return PatchValidation(
                StepResult("failed", _clip(str(exc))),
                original_intact=_is_intact(root, before), **evidence,
            )

        # Copias separadas: lo que hagan los tests no altera lo que ve el re-scan.
        tests_result = _run_check(run_tests, patched)
        baseline = _run_check(rescan, unpatched)
        if baseline.status == "failed":
            rescan_result = _run_check(rescan, scanned)
        elif baseline.status == "passed":
            rescan_result = StepResult("error", "el re-scan no detecta el hallazgo sin el parche")
        else:
            rescan_result = baseline

    return PatchValidation(
        StepResult("passed"), tests_result, rescan_result,
        rollback_diff=rollback, sha256_after=after[target],
        original_intact=_is_intact(root, before), **evidence,
    )


def _snapshot(root: Path) -> dict[str, str]:
    """SHA-256 de cada archivo, sin `.git`. Rechaza lo que pueda sacar la copia de su carpeta."""
    if not root.is_dir():
        raise _Rejected("el proyecto no es un directorio")
    state = {}
    for folder, dirs, files in os.walk(root, onerror=_raise):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in dirs + files:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                link = os.readlink(path)
                if os.path.isabs(link) or not path.resolve().is_relative_to(root):
                    raise _Rejected(f"enlace simbólico que sale del proyecto: {relative}")
                state[relative] = f"enlace:{link}"
            elif stat.S_ISREG(mode):
                if name != ".git":
                    state[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
            elif not stat.S_ISDIR(mode):
                raise _Rejected(f"archivo especial: {relative}")
    return state


def _raise(error: OSError) -> None:
    raise error


def _is_intact(root: Path, before: dict[str, str]) -> bool:
    try:
        return _snapshot(root) == before
    except (_Rejected, OSError):
        return False


def _authorize(diff: str, allowed: list[str], files: dict[str, str]) -> tuple[str, str]:
    """El único archivo que toca el diff y el diff normalizado, o _Rejected."""
    for path in allowed:
        # Las claves de `files` son rutas relativas ya normalizadas: aquí caen las absolutas,
        # las que llevan `..`, los directorios, `.git` y lo situado tras un enlace.
        if path not in files or files[path].startswith("enlace:"):
            raise _Rejected(f"la ruta permitida no es un archivo normal del proyecto: {path!r}")
    for path in allowed:
        patch = _only_touches(diff, path)
        if patch is not None:
            return path, patch if patch.endswith("\n") else patch + "\n"
    raise _Rejected("el diff no se limita a modificar un archivo permitido")


def _copy(source: Path, destination: Path) -> None:
    # Sin `.git`: su configuración puede definir filtros que git ejecutaría al aplicar.
    shutil.copytree(source, destination, symlinks=True, ignore=shutil.ignore_patterns(".git"))


def _git_apply(patch: str, cwd: Path) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {
        "GIT_CEILING_DIRECTORIES": str(cwd.parent),  # no usar un repositorio que contenga work_dir
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C",
    }
    for argv in (["git", "apply", "--check", "-"], ["git", "apply", "-"]):
        done = subprocess.run(
            argv, check=False, cwd=cwd, env=env,
            input=patch.encode("utf-8", "surrogateescape"),
            capture_output=True, timeout=_GIT_TIMEOUT,
        )
        if done.returncode != 0:
            raise _ApplyFailed(done.stderr.decode("utf-8", "replace").strip() or "git apply falló")


def _match_line_endings(patch: str, content: bytes) -> str:
    """Devuelve a las líneas del parche el CRLF que perdió al normalizarse.

    Solo si todo el archivo usa CRLF. Con finales mezclados el parche queda
    como está y git lo rechaza si no coincide, en vez de adivinar.
    """
    newlines = content.count(b"\n")
    if not newlines or content.count(b"\r\n") != newlines:
        return patch
    lines, in_hunk = patch.split("\n")[:-1], False
    for i, line in enumerate(lines):
        if line.startswith("@@ "):
            in_hunk = True
        elif in_hunk and line[:1] in ("", " ", "+", "-"):
            # La línea final sin salto tampoco lleva retorno de carro.
            unterminated = lines[i + 1:i + 2] and lines[i + 1].startswith("\\")
            lines[i] = (line or " ") + ("" if unterminated else "\r")
    return "\n".join(lines) + "\n"


def _reverse_diff(path: str, original: bytes, patched: bytes) -> str:
    """Diff que devuelve `patched` a `original`, con la marca de fin de archivo sin salto."""
    def lines(content: bytes) -> list[str]:
        parts = content.decode("utf-8", "surrogateescape").split("\n")
        return [part + "\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])

    return "".join(
        line if line.endswith("\n") else line + "\n\\ No newline at end of file\n"
        for line in difflib.unified_diff(lines(patched), lines(original), f"a/{path}", f"b/{path}")
    )


def _run_check(check: Check, sandbox: Path) -> StepResult:
    try:
        outcome = check(sandbox)
    except Exception as exc:  # noqa: BLE001 - un callback roto es un resultado, no una caída
        return StepResult("error", _clip(f"{type(exc).__name__}: {exc}"))
    if not isinstance(outcome, CheckOutcome) or not isinstance(outcome.ok, bool):
        return StepResult("error", "el callback no devolvió un CheckOutcome válido")
    return StepResult("passed" if outcome.ok else "failed", _clip(str(outcome.output)))


def _clip(text: str) -> str:
    """Conserva el final, donde los tests resumen el resultado."""
    return text if len(text) <= _MAX_DETAIL else "[…]\n" + text[-_MAX_DETAIL:]
