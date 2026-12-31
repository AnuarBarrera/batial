"""Fase 2b: validar los parches propuestos en un contenedor, sin tocar el proyecto."""
import json
import os
import shlex
import subprocess
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cybersec.application.patch_validation import (
    CheckOutcome,
    PatchValidation,
    StepResult,
)
from cybersec.application.patch_verifier import PatchVerifier, stage_project
from cybersec.application.patcher import PatchProposer, write_patch_files
from cybersec.application.report import format_report_text
from cybersec.cli import cli
from cybersec.domain.entities import Finding, ScanScope, SecurityReport
from cybersec.domain.llm_adapter import Message, TokenUsage
from cybersec.infrastructure.container import ContainerRunner, SandboxUnavailable
from cybersec.infrastructure.tools.registry import get_registry

CODE = "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n"
FIX = ("--- a/app.py\n+++ b/app.py\n@@ -2,4 +2,4 @@\n \n \n def run(cmd):\n"
       "-    return subprocess.call(cmd, shell=True)\n+    return subprocess.call(cmd)\n")


def _finding(diff=FIX, evidence="B602 en app.py:5", path="app.py", **kwargs):
    return Finding(id="F001", title="Shell", severity="High", evidence=evidence, recommendation="r",
                   file_path=path, patch_diff=diff, patch_status="proposed", **kwargs)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(CODE)
    (root / ".gitignore").write_text(".env\nvenv/\n")
    (root / ".env").write_text("CLAVE=ficticia99\n")
    (root / "venv").mkdir()
    (root / "venv" / "python").symlink_to("/usr/bin/python3")
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "add", "app.py", ".gitignore"], check=True)
    return root


def _verify(repo, finding, run_tests=lambda path: CheckOutcome(True, "3 passed")):
    PatchVerifier(str(repo), run_tests).verify_all([finding])
    return finding.validation


def test_stage_leaves_out_ignored_files_and_new_env_files(repo, tmp_path):
    (repo / "nuevo.py").write_text("x = 1\n")
    (repo / ".env.local").write_text("CLAVE=ficticia99\n")
    stage_project(repo, tmp_path / "copia")
    assert sorted(p.name for p in (tmp_path / "copia").rglob("*")) == [".gitignore", "app.py", "nuevo.py"]


def test_stage_keeps_versioned_files(repo, tmp_path):
    stage_project(repo, tmp_path / "copia")
    assert sorted(p.name for p in (tmp_path / "copia").rglob("*")) == [".gitignore", "app.py"]


def test_stage_without_git_leaves_out_env_and_dependencies(repo, tmp_path):
    subprocess.run(["rm", "-rf", str(repo / ".git")], check=True)
    stage_project(repo, tmp_path / "copia")
    assert sorted(p.name for p in (tmp_path / "copia").rglob("*")) == [".gitignore", "app.py"]


def test_good_patch_is_verified_and_the_project_is_untouched(repo):
    v = _verify(repo, _finding())
    assert v.resolved, v
    assert "avisos leves nuevos: B603" in v.rescan.detail
    assert (repo / "app.py").read_text() == CODE
    assert "+    return subprocess.call(cmd, shell=True)" in v.rollback_diff


def test_patch_that_does_not_fix_the_finding_is_not_resolved(repo):
    v = _verify(repo, _finding(FIX.replace("+    return subprocess.call(cmd)", "+    return subprocess.call(cmd + '', shell=True)")))
    assert v.application.status == "passed" and v.rescan.status == "failed"


def test_nosec_does_not_count_as_a_fix(repo):
    v = _verify(repo, _finding(FIX.replace("+    return subprocess.call(cmd)", "+    return subprocess.call(cmd, shell=True)  # nosec")))
    assert v.rescan.status == "failed" and "nosec" in v.rescan.detail


def test_patch_that_adds_another_problem_is_not_resolved(repo):
    v = _verify(repo, _finding(FIX.replace("+    return subprocess.call(cmd)", "+    return eval(cmd)")))
    assert v.rescan.status == "failed" and "B307" in v.rescan.detail


def test_finding_no_tool_can_see_is_not_called_resolved(repo):
    v = _verify(repo, _finding(evidence="falta autenticación"))
    assert not v.resolved and v.rescan.status == "error"


def test_failing_tests_block_the_patch(repo):
    calls = []

    def run_tests(path):
        calls.append((path / "app.py").read_text())
        return CheckOutcome("shell=True" in calls[-1], "1 failed")

    v = _verify(repo, _finding(), run_tests)
    assert calls[0] == CODE and len(calls) == 2
    assert v.tests.status == "failed" and not v.resolved


def test_tests_already_broken_are_not_blamed_on_the_patch(repo):
    v = _verify(repo, _finding(), lambda path: CheckOutcome(False, "1 failed"))
    assert v.tests.status == "error" and "sin el parche" in v.tests.detail


def test_accepted_or_unpatched_findings_are_skipped(repo):
    finding = _finding()
    finding.patch_status = "error"
    assert _verify(repo, finding, lambda path: pytest.fail("no debe ejecutar pruebas")) is None


def test_ignored_target_is_rejected(repo):
    (repo / ".gitignore").write_text(".env\nvenv/\nsuelto.py\n")
    (repo / "suelto.py").write_text(CODE)
    v = _verify(repo, _finding(FIX.replace("app.py", "suelto.py"), path="suelto.py"))
    assert v.application.status == "rejected"


class FakeOsv:
    """OSV ficticio: demo<2 tiene CVE-1."""
    def execute(self, manifest_path, code_directory):
        from cybersec.domain.tools import ToolResult
        lines = Path(manifest_path).read_text().splitlines()
        pins = [line.split("==") for line in lines if "==" in line]
        return ToolResult(content="", tool_name="x", success=True, metadata={
            "skipped_lines": [i for i, line in enumerate(lines, 1) if "==" not in line],
            "queried_packages": [{"package": n, "version": v, "success": True, "advisories":
                                  [{"id": "GHSA-1", "aliases": ["CVE-2026-1"]}] if v < "2" else []} for n, v in pins]})


@pytest.mark.parametrize("new,status", [("demo==2.0", "passed"), ("demo==1.5", "failed"), ("demo>=1.0", "error")])
def test_dependency_patch_is_checked_against_advisories(repo, new, status):
    (repo / "requirements.txt").write_text("demo==1.0\n")
    subprocess.run(["git", "-C", str(repo), "add", "requirements.txt"], check=True)
    diff = f"--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1,1 +1,1 @@\n-demo==1.0\n+{new}\n"
    finding = _finding(diff, evidence="CVE-2026-1", path="requirements.txt")
    PatchVerifier(str(repo), lambda path: CheckOutcome(True), osv=FakeOsv()).verify_all([finding])
    assert finding.validation.rescan.status == status


# --- Informe y archivos ---

def test_report_shows_the_evidence_and_the_verdict(repo, tmp_path):
    finding = _finding()
    _verify(repo, finding, lambda path: CheckOutcome(True, "3 passed"))
    paths = write_patch_files([finding], str(tmp_path / "out"))
    text = format_report_text(SecurityReport(scope=ScanScope("localhost"), findings=[finding]), paths)
    assert "VERIFICADO" in text and "NO VERIFICADO" not in text and "3 passed" in text
    rollback = next((tmp_path / "out").glob("*rollback*"))
    assert str(rollback) in text
    subprocess.run(["git", "apply", paths["F001"]], cwd=repo, check=True)
    subprocess.run(["git", "apply", str(rollback)], cwd=repo, check=True)
    assert (repo / "app.py").read_text() == CODE


def test_report_hides_secrets_printed_by_the_tests():
    finding = _finding(validation=PatchValidation(
        StepResult("passed"), StepResult("failed", "E password='Ficticia99xyz'"), StepResult("passed")))
    text = format_report_text(SecurityReport(scope=ScanScope("localhost"), findings=[finding]))
    assert "NO VERIFICADO" in text and "Ficticia99xyz" not in text


# --- Contenedor ---

def test_container_is_locked_down(tmp_path):
    argv = ContainerRunner("img", "pytest -q").command(tmp_path, "nombre")
    text = " ".join(argv)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--pull never", "--pids-limit", "--memory", "--cpus", f"--user {os.getuid()}:"):
        assert flag in text
    assert f"type=bind,src={tmp_path},dst=/src,readonly" in argv
    assert "docker.sock" not in text and "--privileged" not in text
    assert argv[-2:] == ["pytest", "-q"]


def test_missing_image_is_reported_before_starting(monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "No such image"))
    with pytest.raises(SandboxUnavailable, match="img"):
        ContainerRunner("img", "pytest").check()


@pytest.mark.parametrize("args,message", [
    (["--validate-patches"], "--propose-patches"),
    (["--validate-patches", "--propose-patches"], "--sandbox-image"),
    (["--validate-patches", "--propose-patches", "--sandbox-image", "x"], "--test-cmd"),
])
def test_cli_asks_for_what_validation_needs(tmp_path, args, message):
    result = CliRunner().invoke(cli, ["scan", "--code-dir", str(tmp_path), *args])
    assert result.exit_code == 2 and message in result.output


# Con Docker real: CYBERSEC_SANDBOX_TEST_IMAGE=batial/pruebas:latest
IMAGE = os.environ.get("CYBERSEC_SANDBOX_TEST_IMAGE")
real = pytest.mark.skipif(not IMAGE, reason="requiere CYBERSEC_SANDBOX_TEST_IMAGE")


def _run(tmp_path, script, **kwargs):
    return ContainerRunner(IMAGE, shlex.join(["python", "-c", script]), **kwargs)(tmp_path)


@real
def test_real_container_reports_success_failure_and_output(tmp_path):
    (tmp_path / "a.txt").write_text("hola")
    ok = _run(tmp_path, "print(open('a.txt').read())")
    assert ok.ok and "hola" in ok.output
    assert not _run(tmp_path, "raise SystemExit(1)").ok


@real
def test_real_container_has_no_network_and_cannot_write_outside(tmp_path):
    (tmp_path / "a.txt").write_text("hola")
    script = ("import socket,os\n"
              "try: socket.create_connection(('1.1.1.1',53),3); print('RED')\n"
              "except OSError: print('sin red')\n"
              "open('a.txt','w').write('x')\n"
              "for p in ('/src/a.txt','/etc/x'):\n"
              "  try: open(p,'w'); print('ESCRIBE')\n"
              "  except OSError: print('solo lectura')\n"
              "print('uid', os.getuid())")
    out = _run(tmp_path, script)
    assert out.ok, out
    assert "sin red" in out.output and "RED" not in out.output and "ESCRIBE" not in out.output
    assert (tmp_path / "a.txt").read_text() == "hola"


@real
def test_real_container_stops_on_timeout(tmp_path):
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _run(tmp_path, "import time; time.sleep(60)", timeout=3)
    assert time.monotonic() - start < 25
    names = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, check=True).stdout
    assert f"batial-pruebas-{os.getpid()}-" not in names


@real
def test_real_container_bounds_the_output(tmp_path):
    out = _run(tmp_path, "print('x' * 50_000_000); print('final')")
    assert out.ok and len(out.output) < 20_000 and out.output.rstrip().endswith("final")


@real
def test_real_container_missing_command_is_an_error_not_a_failure(tmp_path):
    with pytest.raises(RuntimeError):
        ContainerRunner(IMAGE, "no-existe-esto")(tmp_path)


# --- Un corte a mitad no debe perder lo ya pagado ---

class PatchLLM:
    def __init__(self, fail_on=99):
        self.calls, self.fail_on = 0, fail_on

    def chat(self, messages, tools=None):
        self.calls += 1
        if self.calls == self.fail_on:
            raise KeyboardInterrupt
        return Message(role="assistant", content="```json\n" + json.dumps({"diff": FIX, "explanation": "x"}) + "\n```",
                       token_usage=TokenUsage(100, 10, 5))


def test_each_patch_is_reported_as_soon_as_it_exists_and_usage_is_counted(repo):
    findings = [_finding(diff=""), _finding(diff="")]
    seen, steps = [], []
    proposer = PatchProposer(PatchLLM(), get_registry(), on_progress=steps.append, on_patch=lambda f: seen.append(f.patch_status))
    proposer.propose_all(findings, str(repo))
    assert seen == ["proposed", "proposed"] and len(steps) == 2 and "1/2" in steps[0]
    assert proposer.usage.total == 230


def test_interrupted_run_keeps_finished_patches_and_the_analysis(repo, tmp_path):
    item = {"title": "Shell", "severity": "High", "evidence": "B602", "recommendation": "r", "file_path": "app.py"}
    answer = "HALLAZGOS_JSON:\n```json\n" + json.dumps([item, item]) + "\n```\nPRÓXIMOS PASOS:\n1. x"
    analyst, out = MagicMock(), tmp_path / "out"
    analyst.chat.return_value = Message(role="assistant", content=answer)
    patcher = PatchLLM(fail_on=2)
    with patch("cybersec.cli._build_adapter", return_value=analyst), \
            patch("cybersec.cli.PatchProposer", side_effect=lambda _llm, *a, **k: PatchProposer(patcher, *a, **k)):
        result = CliRunner().invoke(cli, ["scan", "--adapter", "vertex", "--code-dir", str(repo), "--type", "config",
                                          "--propose-patches", "--patch-dir", str(out)])
    assert result.exit_code != 0
    assert [p.name for p in out.glob("*.patch")] == ["F001-shell.patch"]
    assert "Shell" in result.output and "HALLAZGOS" in result.output
