"""Gate de validación de parches sobre copias sintéticas (BAT-005).

Todo ocurre en tmp_path. Los tests del proyecto y el re-scan son callbacks de
Python; el único proceso externo permitido es `git apply`.
"""

import hashlib
import os
import socket
import subprocess
from pathlib import Path

import pytest

from cybersec.application import patch_validation
from cybersec.application.patch_validation import CheckOutcome, validate_patch

VULNERABLE = "import os\n\n\ndef run(cmd):\n    return os.system(cmd)\n\n\nNAME = 'demo'\n"
FIXED = VULNERABLE.replace("os.system(cmd)", "os.spawnvp(os.P_WAIT, cmd[0], cmd)")


def _diff(path="app/run.py", new="    return os.spawnvp(os.P_WAIT, cmd[0], cmd)"):
    return (
        f"--- a/{path}\n+++ b/{path}\n@@ -2,5 +2,5 @@\n \n \n def run(cmd):\n"
        f"-    return os.system(cmd)\n+{new}\n \n"
    )


def _tree(root):
    """Contenido, enlaces y permisos de un árbol, sin seguir enlaces."""
    state = {}
    for path in sorted(root.rglob("*")):
        key = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[key] = ("link", os.readlink(path))
        elif path.is_file():
            state[key] = ("file", path.stat().st_mode, path.read_bytes())
        else:
            state[key] = ("dir",)
    return state


@pytest.fixture(autouse=True)
def processes(monkeypatch, tmp_path):
    """Registra los procesos y comprueba al final que solo hubo `git apply` en tmp_path."""
    calls, forbidden = [], []
    real_run = subprocess.run

    def guarded_run(argv, **kwargs):
        calls.append(argv)
        allowed = (
            argv in (["git", "apply", "--check", "-"], ["git", "apply", "-"])
            and not kwargs.get("shell")
            and Path(kwargs["cwd"]).resolve().is_relative_to(tmp_path.resolve())
        )
        if not allowed:
            forbidden.append(argv)
            raise AssertionError(f"proceso no permitido: {argv}")
        return real_run(argv, **kwargs)

    def no_network(*args, **kwargs):
        forbidden.append("socket")
        raise AssertionError("la prueba intentó usar la red")

    monkeypatch.setattr(patch_validation.subprocess, "run", guarded_run)
    monkeypatch.setattr(socket, "socket", no_network)
    yield calls
    assert forbidden == []


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "proyecto"
    (root / "app").mkdir(parents=True)
    (root / "app" / "run.py").write_text(VULNERABLE, encoding="utf-8")
    (root / "app" / "other.py").write_text(VULNERABLE, encoding="utf-8")
    (root / "README.md").write_text("demo\n", encoding="utf-8")
    return root


class _Checks:
    """Callbacks falsos que leen la copia y anotan lo que vieron."""

    def __init__(self, tests_pass=True):
        self.tests_pass = tests_pass
        self.tested, self.scanned = [], []

    def run_tests(self, sandbox):
        self.tested.append((sandbox, (sandbox / "app/run.py").read_text(encoding="utf-8")))
        return CheckOutcome(self.tests_pass, "3 passed" if self.tests_pass else "1 failed")

    def rescan(self, sandbox):
        source = (sandbox / "app/run.py").read_text(encoding="utf-8")
        self.scanned.append((sandbox, source))
        present = "os.system" in source
        return CheckOutcome(not present, "B605 presente" if present else "sin hallazgos")


def _validate(project, tmp_path, diff, checks, allowed=("app/run.py",), **overrides):
    work = tmp_path / "trabajo"
    work.mkdir(exist_ok=True)
    callbacks = {"run_tests": checks.run_tests, "rescan": checks.rescan, **overrides}
    return validate_patch(project, diff, allowed_files=allowed, work_dir=work, **callbacks)


def _assert_rejected(result, checks, processes, project, before, tmp_path):
    """Rechazo previo a cualquier escritura: ni copia, ni proceso, ni callbacks."""
    assert result.application.status == "rejected"
    assert (result.tests.status, result.rescan.status) == ("not_run", "not_run")
    assert result.resolved is False
    assert result.rollback_diff == ""
    assert processes == []
    assert (checks.tested, checks.scanned) == ([], [])
    assert _tree(project) == before
    assert list((tmp_path / "trabajo").iterdir()) == []


def test_valid_patch_is_resolved_with_evidence_and_original_untouched(project, tmp_path):
    before, checks = _tree(project), _Checks()

    result = _validate(project, tmp_path, _diff(), checks)

    assert result.resolved is True
    assert [s.status for s in (result.application, result.tests, result.rescan)] == ["passed"] * 3
    assert (result.tests.detail, result.rescan.detail) == ("3 passed", "sin hallazgos")
    assert result.target == "app/run.py"
    assert result.sha256_before == hashlib.sha256(VULNERABLE.encode()).hexdigest()
    assert result.sha256_after == hashlib.sha256(FIXED.encode()).hexdigest()

    # Tests sobre lo parcheado; el re-scan compara antes y después.
    assert [source for _, source in checks.tested] == [FIXED]
    assert [source for _, source in checks.scanned] == [VULNERABLE, FIXED]
    sandboxes = [path for path, _ in checks.tested + checks.scanned]
    assert all(not path.is_relative_to(project) for path in sandboxes)

    assert _tree(project) == before
    assert result.original_intact is True
    assert list((tmp_path / "trabajo").iterdir()) == []


@pytest.mark.parametrize("original", [VULNERABLE, VULNERABLE.rstrip("\n")], ids=["newline", "no-newline"])
def test_rollback_diff_restores_the_exact_original_bytes(project, tmp_path, original):
    target = project / "app/run.py"
    target.write_text(original, encoding="utf-8")

    result = _validate(project, tmp_path, _diff(), _Checks())
    assert result.resolved is True

    target.write_text(original.replace("os.system(cmd)", "os.spawnvp(os.P_WAIT, cmd[0], cmd)"), encoding="utf-8")
    assert hashlib.sha256(target.read_bytes()).hexdigest() == result.sha256_after
    subprocess.run(["git", "apply", "-"], cwd=project, input=result.rollback_diff.encode(), check=True)
    assert target.read_bytes() == original.encode()


@pytest.mark.parametrize("diff", [
    "",
    "esto no es un diff",
    _diff("../fuera.py"),
    _diff("app/../../fuera.py"),
    _diff("/etc/demo.conf"),
    _diff("app/other.py"),
    _diff() + _diff("app/other.py"),
    "--- /dev/null\n+++ b/app/nuevo.py\n@@ -0,0 +1 @@\n+x = 1\n",
    "--- a/app/run.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-import os\n",
    "diff --git a/app/run.py b/app/run.py\nold mode 100644\nnew mode 100755\n" + _diff(),
    "diff --git a/app/run.py b/app/otro.py\nrename from app/run.py\nrename to app/otro.py\n",
], ids=[
    "empty", "not-a-diff", "traversal", "inner-traversal", "absolute", "out-of-scope",
    "in-scope-plus-other", "create", "delete", "mode-change", "rename",
])
def test_diff_outside_scope_is_rejected_before_any_write(project, tmp_path, processes, diff):
    before, checks = _tree(project), _Checks()
    result = _validate(project, tmp_path, diff, checks)
    _assert_rejected(result, checks, processes, project, before, tmp_path)


@pytest.mark.parametrize("path", [
    "../fuera.py", "app/../../fuera.py", "app/../app/run.py", "app/no_existe.py", "app", ".git/config", "",
])
def test_unsafe_allowlist_entry_is_rejected_even_if_the_diff_matches_it(
    project, tmp_path, processes, path,
):
    (tmp_path / "fuera.py").write_text(VULNERABLE, encoding="utf-8")
    (project / ".git").mkdir()
    (project / ".git" / "config").write_text(VULNERABLE, encoding="utf-8")
    before, checks = _tree(project), _Checks()

    result = _validate(project, tmp_path, _diff(path), checks, allowed=(path,))

    _assert_rejected(result, checks, processes, project, before, tmp_path)
    assert (tmp_path / "fuera.py").read_text(encoding="utf-8") == VULNERABLE


def test_absolute_allowlist_entry_is_rejected(project, tmp_path, processes):
    path = str(project / "app/run.py")
    before, checks = _tree(project), _Checks()
    result = _validate(project, tmp_path, _diff(path), checks, allowed=(path,))
    _assert_rejected(result, checks, processes, project, before, tmp_path)


@pytest.mark.parametrize("kind", ["file", "directory", "unrelated", "absolute-inside"])
def test_symlink_escape_is_rejected_before_any_write(project, tmp_path, processes, kind):
    outside = tmp_path / "externo"
    outside.mkdir()
    (outside / "run.py").write_text(VULNERABLE, encoding="utf-8")
    path = {
        "file": "app/enlace.py", "directory": "enlace/run.py",
        # El diff toca un archivo normal, pero la copia tendría una salida al exterior o al original.
        "unrelated": "app/run.py", "absolute-inside": "app/run.py",
    }[kind]
    link, target = {
        "file": ("app/enlace.py", outside / "run.py"),
        "directory": ("enlace", outside),
        "unrelated": ("datos", Path("../externo")),
        "absolute-inside": ("alias.py", project / "app/other.py"),
    }[kind]
    (project / link).symlink_to(target)
    before, checks = _tree(project), _Checks()

    result = _validate(project, tmp_path, _diff(path), checks, allowed=(path,))

    _assert_rejected(result, checks, processes, project, before, tmp_path)
    assert (outside / "run.py").read_text(encoding="utf-8") == VULNERABLE


def test_internal_relative_symlink_does_not_block_validation(project, tmp_path):
    (project / "alias.py").symlink_to("app/other.py")
    before = _tree(project)
    assert _validate(project, tmp_path, _diff(), _Checks()).resolved is True
    assert _tree(project) == before


def test_target_that_is_itself_a_symlink_is_rejected(project, tmp_path, processes):
    (project / "app/alias.py").symlink_to("run.py")
    before, checks = _tree(project), _Checks()
    result = _validate(project, tmp_path, _diff("app/alias.py"), checks, allowed=("app/alias.py",))
    _assert_rejected(result, checks, processes, project, before, tmp_path)


def test_work_dir_inside_the_project_is_rejected(project, tmp_path, processes):
    before, checks = _tree(project), _Checks()
    result = validate_patch(
        project, _diff(), allowed_files=("app/run.py",), work_dir=project / "app",
        run_tests=checks.run_tests, rescan=checks.rescan,
    )
    assert result.application.status == "rejected"
    assert (processes, checks.tested, _tree(project)) == ([], [], before)


def test_patch_that_does_not_apply_fails_without_running_checks(project, tmp_path):
    before, checks = _tree(project), _Checks()
    diff = _diff().replace("os.system(cmd)", "os.popen(cmd)")

    result = _validate(project, tmp_path, diff, checks)

    assert result.application.status == "failed"
    assert "app/run.py" in result.application.detail  # diagnóstico de git
    assert (result.tests.status, result.rescan.status) == ("not_run", "not_run")
    assert (checks.tested, checks.scanned) == ([], [])
    assert result.resolved is False
    assert _tree(project) == before


def test_failing_project_tests_never_resolve(project, tmp_path):
    result = _validate(project, tmp_path, _diff(), _Checks(tests_pass=False))

    assert result.application.status == "passed"
    assert (result.tests.status, result.tests.detail) == ("failed", "1 failed")
    assert result.rescan.status == "passed"  # se informa aparte
    assert result.resolved is False
    assert result.rollback_diff


def test_finding_still_present_after_patch_never_resolves(project, tmp_path):
    diff = _diff(new="    return os.system(str(cmd))")
    result = _validate(project, tmp_path, diff, _Checks())

    assert (result.application.status, result.tests.status) == ("passed", "passed")
    assert (result.rescan.status, result.rescan.detail) == ("failed", "B605 presente")
    assert result.resolved is False


def test_rescan_that_never_saw_the_finding_proves_nothing(project, tmp_path):
    result = _validate(project, tmp_path, _diff(), _Checks(),
                       rescan=lambda sandbox: CheckOutcome(True, "sin hallazgos"))
    assert result.rescan.status == "error"
    assert result.resolved is False


@pytest.mark.parametrize("step", ["run_tests", "rescan"])
@pytest.mark.parametrize("misbehave", ["raises", "returns-none", "truthy-not-bool"])
def test_broken_callback_is_an_error_not_a_pass(project, tmp_path, step, misbehave):
    def broken(sandbox):
        if misbehave == "raises":
            raise RuntimeError("callback caído")
        return None if misbehave == "returns-none" else CheckOutcome("no", "")

    result = _validate(project, tmp_path, _diff(), _Checks(), **{step: broken})

    failed = result.tests if step == "run_tests" else result.rescan
    other = result.rescan if step == "run_tests" else result.tests
    assert (failed.status, other.status) == ("error", "passed")
    assert result.resolved is False


def test_project_tests_cannot_doctor_what_the_rescan_sees(project, tmp_path):
    def tests_that_edit(sandbox):
        (sandbox / "app/run.py").write_text("", encoding="utf-8")
        return CheckOutcome(True, "ok")

    diff = _diff(new="    return os.system(str(cmd))")
    result = _validate(project, tmp_path, diff, _Checks(), run_tests=tests_that_edit)
    assert result.rescan.status == "failed"
    assert result.resolved is False


def test_callback_that_alters_the_original_is_detected(project, tmp_path):
    def tests_that_escape(sandbox):
        (project / "README.md").write_text("alterado\n", encoding="utf-8")
        return CheckOutcome(True, "ok")

    result = _validate(project, tmp_path, _diff(), _Checks(), run_tests=tests_that_escape)
    assert result.original_intact is False
    assert result.resolved is False


def test_git_metadata_of_the_project_is_not_copied(project, tmp_path):
    (project / ".git").mkdir()
    (project / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    seen = []

    def run_tests(sandbox):
        seen.append((sandbox / ".git").exists())
        return CheckOutcome(True, "ok")

    assert _validate(project, tmp_path, _diff(), _Checks(), run_tests=run_tests).resolved is True
    assert seen == [False]


def _crlf(text):
    return text.replace("\n", "\r\n")


def _validate_capturing(project, tmp_path, diff):
    """Valida y devuelve también los bytes exactos que vieron los tests."""
    seen = []

    def run_tests(sandbox):
        seen.append((sandbox / "app/run.py").read_bytes())
        return CheckOutcome(True, "ok")

    return _validate(project, tmp_path, diff, _Checks(), run_tests=run_tests), seen


@pytest.mark.parametrize("attributes", [None, "* text=auto\n", "*.py text eol=crlf\n"],
                         ids=["no-attributes", "text-auto", "eol-crlf"])
@pytest.mark.parametrize("diff", [
    _diff(),  # como lo entrega PatchProposer, que normaliza los saltos
    _crlf(_diff()),
], ids=["lf-diff", "crlf-diff"])
def test_crlf_file_is_patched_and_rolled_back_byte_for_byte(project, tmp_path, diff, attributes):
    target = project / "app/run.py"
    original, fixed = _crlf(VULNERABLE).encode(), _crlf(FIXED).encode()
    target.write_bytes(original)
    if attributes:
        (project / ".gitattributes").write_text(attributes, encoding="utf-8")
    before = _tree(project)

    result, seen = _validate_capturing(project, tmp_path, diff)

    assert result.application.detail == ""
    assert result.resolved is True
    assert seen == [fixed]
    assert result.sha256_before == hashlib.sha256(original).hexdigest()
    assert result.sha256_after == hashlib.sha256(fixed).hexdigest()
    assert _tree(project) == before

    # Los dos diffs de la evidencia sirven tal cual sobre los bytes reales.
    for evidence, expected in ((result.patch_diff, fixed), (result.rollback_diff, original)):
        subprocess.run(["git", "apply", "-"], cwd=project, input=evidence.encode(), check=True)
        assert target.read_bytes() == expected


def test_crlf_file_without_final_newline_keeps_its_ending(project, tmp_path):
    (project / "app/run.py").write_bytes(_crlf(VULNERABLE.rstrip("\n")).encode())
    diff = (
        "--- a/app/run.py\n+++ b/app/run.py\n@@ -4,5 +4,5 @@\n def run(cmd):\n"
        "-    return os.system(cmd)\n+    return None\n\n\n"
        " NAME = 'demo'\n\\ No newline at end of file\n"
    )

    result, seen = _validate_capturing(project, tmp_path, diff)

    assert result.application.detail == ""
    assert seen == [_crlf(VULNERABLE.rstrip("\n").replace("os.system(cmd)", "None")).encode()]


@pytest.mark.parametrize(("original", "diff"), [
    (_crlf(VULNERABLE), _diff().replace("os.system(cmd)", "os.popen(cmd)")),
    # Finales mezclados: no se adivina cuál corresponde a las líneas nuevas.
    (VULNERABLE.replace("(cmd)\n", "(cmd)\r\n"), _diff()),
], ids=["wrong-context", "mixed-endings"])
def test_incompatible_patch_on_crlf_content_fails_cleanly(project, tmp_path, original, diff):
    (project / "app/run.py").write_bytes(original.encode())
    before, checks = _tree(project), _Checks()

    result = _validate(project, tmp_path, diff, checks)

    assert result.application.status == "failed"
    assert "app/run.py" in result.application.detail
    assert (result.tests.status, result.rescan.status) == ("not_run", "not_run")
    assert (checks.tested, checks.scanned) == ([], [])
    assert (result.resolved, result.original_intact) == (False, True)
    assert _tree(project) == before
    assert list((tmp_path / "trabajo").iterdir()) == []
