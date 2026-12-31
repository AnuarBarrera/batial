"""`scan` no debe enviar al modelo los secretos del sistema analizado. Todos los valores son ficticios."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from cybersec.application.agent import SecurityAgent
from cybersec.application.context_loader import load_project_context
from cybersec.application.patcher import PatchProposer, write_patch_files
from cybersec.application.report import format_report_text
from cybersec.domain.entities import Finding, ScanScope, SecurityReport
from cybersec.domain.llm_adapter import Message
from cybersec.domain.tools import ToolResult
from cybersec.infrastructure.bandit_scan import scan_python
from cybersec.infrastructure.redaction import redact, redact_log_line
from cybersec.infrastructure.tools import config_checker
from cybersec.infrastructure.tools.code_reader import CodeReaderTool
from cybersec.infrastructure.tools.log_analyzer import LogAnalyzerTool
from cybersec.infrastructure.tools.registry import get_registry
from cybersec.infrastructure.tools.static_analyzer import StaticAnalyzerTool

SECRET = "Ficticia99xyz"


class ScriptedLLM:
    def __init__(self, *responses):
        self.responses, self.seen = list(responses), []

    def chat(self, messages, tools=None):
        self.seen.append(list(messages))
        return self.responses.pop(0) if self.responses else Message(role="assistant", content="fin")

    @property
    def sent(self):
        return "\n".join((m.content or "") + "".join(r["content"] for r in m.tool_results or [])
                         for messages in self.seen for m in messages)


def _call(name, **args):
    return Message(role="assistant", content="", tool_calls=[{"name": name, "args": args}])


@pytest.mark.parametrize("name,line", [
    ("settings.py", f'DB_PASSWORD = "{SECRET}"'),
    ("config.yml", f"password: {SECRET}"),
    ("Dockerfile.conf", f"password={SECRET}"),
    ("app_config.py", f'URL = "postgres://app:{SECRET}@db/x"'),
    (".env", f"DB_PASSWORD={SECRET}"),
    ("CLAUDE.md", f"- password: {SECRET}"),
])
def test_nothing_sent_to_the_model_contains_file_secrets(tmp_path, name, line):
    (tmp_path / name).write_text(line + "\n")
    llm = ScriptedLLM(_call("read_code_snippet", file_path=str(tmp_path / name)))
    SecurityAgent(llm, get_registry()).run(
        ScanScope("localhost", code_directory=str(tmp_path), analysis_types=["code"]),
        project_context=load_project_context(str(tmp_path)))
    assert name in llm.sent
    assert SECRET not in llm.sent
    assert "[REDACTED]" in llm.sent


def test_the_model_is_told_what_the_mark_means(tmp_path):
    llm = ScriptedLLM()
    SecurityAgent(llm, get_registry()).run(ScanScope("localhost", analysis_types=["logs"]))
    first = llm.seen[0][0].content
    assert "[REDACTED]" in first and "hardcodeada" in first


def test_secret_cut_by_the_audit_summary_does_not_leak():
    """La auditoría recorta a 400 caracteres: hay que ocultar antes de cortar."""
    class Tool:
        def execute(self, **kwargs):
            return ToolResult(content="x" * 380 + f" password='{SECRET * 3}'", tool_name="x", success=True)

    llm = ScriptedLLM(_call("check_configs"))
    SecurityAgent(llm, {"check_configs": Tool()}).run(ScanScope("localhost", analysis_types=["config"]))
    assert "x" * 380 in llm.sent
    assert "Fict" not in llm.sent


def test_private_key_beyond_the_line_limit_stays_hidden(tmp_path):
    path = tmp_path / "a.py"
    path.write_text("\n" * 990 + 'K = """-----BEGIN PRIVATE KEY-----\n' + f"{SECRET}\n" * 30
                    + '-----END PRIVATE KEY-----"""\n')
    content = CodeReaderTool().execute(file_path=str(path), code_directory=str(tmp_path)).content
    assert "archivo truncado" in content
    assert SECRET not in content


@pytest.mark.parametrize("line", [
    f"GET /x?token={SECRET}&a=1 HTTP/1.1\" 500",
    f"COMMAND=/usr/bin/app --password {SECRET}",
    f"COMMAND=/usr/bin/app --db-password={SECRET} --x",
    f"COMMAND=/usr/bin/env API_KEY={SECRET} app",
    f"Authorization: Bearer {SECRET}",
    f"proxy http://u:{SECRET}@host/ fallo",
])
def test_log_lines_hide_secrets(line):
    out = redact_log_line(line)
    assert SECRET not in out and "[REDACTED]" in out


def test_log_line_keeps_what_the_analysis_needs():
    line = '10.0.0.8 - - "GET /login?next=/home HTTP/1.1" 502 157'
    assert redact_log_line(line) == line


def test_log_analyzer_redacts_before_cutting(tmp_path):
    log = tmp_path / "access.log"
    log.write_text('10.0.0.8 - - [01/Jan/2026:00:00:00 +0000] "GET /' + "a" * 45
                   + f'?token={SECRET} HTTP/1.1" 502 157 "-" "-"\n')
    content = LogAnalyzerTool().execute(log_files=[str(log)]).content
    assert "Error HTTP 5xx" in content
    assert "Fict" not in content


def test_bandit_result_does_not_quote_the_password(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")
    (tmp_path / "a.py").write_text("password = 'abc9'\n")
    content = StaticAnalyzerTool().execute(directory=str(tmp_path)).content
    assert "B105" in content
    assert "abc9" not in content


# --- Parches: el modelo ve el archivo sin secretos, pero el parche debe aplicarse al real ---

def _propose(repo, diff):
    finding = Finding(id="F001", title="t", severity="High", evidence="e", recommendation="r", file_path="app.py")
    llm = ScriptedLLM(Message(role="assistant", content="```json\n" + json.dumps({"diff": diff, "explanation": "x"}) + "\n```"))
    PatchProposer(llm, get_registry()).propose_all([finding], str(repo))
    assert SECRET not in llm.sent
    return finding


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_text(f'import os\nPASSWORD = "{SECRET}"\nDEBUG = True\n')
    return root


def _diff(*body):
    return "--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,3 @@\n" + "\n".join(body) + "\n"


@pytest.mark.parametrize("body,expected", [
    ((" import os", '-PASSWORD = "[REDACTED]"', '+PASSWORD = os.environ["PASSWORD"]', " DEBUG = True"),
     'import os\nPASSWORD = os.environ["PASSWORD"]\nDEBUG = True\n'),
    ((" import os", ' PASSWORD = "[REDACTED]"', "-DEBUG = True", "+DEBUG = False"),
     f'import os\nPASSWORD = "{SECRET}"\nDEBUG = False\n'),
])
def test_patch_applies_to_the_real_file(repo, tmp_path, body, expected):
    finding = _propose(repo, _diff(*body))
    assert finding.patch_status == "proposed"
    path = write_patch_files([finding], str(tmp_path / "out"))["F001"]
    subprocess.run(["git", "apply", path], cwd=repo, check=True, capture_output=True)
    assert (repo / "app.py").read_text() == expected


def test_report_and_email_show_the_patch_without_the_secret(repo):
    finding = _propose(repo, _diff(" import os", '-PASSWORD = "[REDACTED]"', "+PASSWORD = None", " DEBUG = True"))
    text = format_report_text(SecurityReport(scope=ScanScope("localhost"), findings=[finding]))
    assert "+PASSWORD = None" in text
    assert SECRET not in text


def test_patch_that_would_write_the_mark_is_discarded(repo):
    finding = _propose(repo, _diff(" import os", '-PASSWORD = "[REDACTED]"', '+PASSWORD = b"[REDACTED]"', " DEBUG = True"))
    assert finding.patch_status == "error"
    assert not finding.patch_diff


# --- Respuesta vacía del supervisor ---

def test_empty_answer_is_retried_and_the_analysis_continues():
    llm = ScriptedLLM(Message(role="assistant", content=""), Message(role="assistant", content="informe real"))
    report, _ = SecurityAgent(llm, {}, audit_adapter=ScriptedLLM(Message(role="assistant", content=""))).run(
        ScanScope("localhost", analysis_types=["logs"]))
    assert "informe real" in report
    assert "GAPS" not in report
    assert "vacía" in llm.seen[1][-1].content


def test_repeated_empty_answers_are_reported_as_a_gap():
    llm = ScriptedLLM(*[Message(role="assistant", content="")] * 5)
    audit = ScriptedLLM(Message(role="assistant", content="informe del auditor"))
    report, _ = SecurityAgent(llm, {}, audit_adapter=audit).run(ScanScope("localhost", analysis_types=["logs"]))
    assert len(llm.seen) == 3
    assert "GAPS DE EVIDENCIA" in report and "vacía" in report
    assert all(m.content or m.tool_calls or m.tool_results for m in audit.seen[0])


def test_empty_final_report_is_reported_as_a_gap():
    llm = ScriptedLLM(_call("x"), Message(role="assistant", content=""))
    report, _ = SecurityAgent(llm, {}, max_iterations=1).run(ScanScope("localhost", analysis_types=["logs"]))
    assert "GAPS DE EVIDENCIA" in report and "vacía" in report


# --- Hallazgos F001 y F002 del scan del 2026-12-31 ---

def test_review_scanner_does_not_store_the_password_bandit_quotes(tmp_path):
    (tmp_path / "a.py").write_text("password = 'abc9'\n")
    found, failed = scan_python(tmp_path, ["a.py"])
    assert not failed and found[0]["title"].startswith("B105")
    assert "abc9" not in str(found)


def test_patch_files_are_private_and_do_not_follow_links(repo, tmp_path):
    finding = _propose(repo, _diff(" import os", '-PASSWORD = "[REDACTED]"', "+PASSWORD = None", " DEBUG = True"))
    path = Path(write_patch_files([finding], str(tmp_path / "out"))["F001"])
    assert path.stat().st_mode & 0o777 == 0o600
    victim = tmp_path / "ajeno.txt"
    victim.write_text("intacto")
    path.unlink()
    path.symlink_to(victim)
    write_patch_files([finding], str(tmp_path / "out"))
    assert victim.read_text() == "intacto" and not path.is_symlink()


# --- Parches de Neon validados el 2026-12-31 (F002, F005 y F011) ---

@pytest.mark.parametrize("text", [
    f"export DB_URLX={SECRET}\n",
    f"  OTRA={SECRET}\n",
    f'LLAVE="uno\n{SECRET}\nfin"\nDEBUG=true\n',
])
def test_env_values_are_hidden_with_export_indentation_or_several_lines(text):
    out = redact(".env", text)
    assert SECRET not in out
    assert out.count("\n") >= text.rstrip("\n").count("\n")
    assert "DEBUG=true" in out or "DEBUG" not in text


def test_compound_annotation_does_not_hide_the_secret_from_the_filter():
    assert SECRET not in redact("a.py", f"password: str | None = '{SECRET}'")


@pytest.mark.parametrize("mode,warns", [(0o640, False), (0o600, False), (0o604, True), (0o444, True), (0o666, True)])
def test_permissions_beyond_the_expected_bits_are_reported(tmp_path, monkeypatch, mode, warns):
    path = tmp_path / "shadow"
    path.write_text("x")
    path.chmod(mode)
    monkeypatch.setattr(config_checker, "SENSITIVE_FILES", [(str(path), 0o640, "aviso")])
    assert ("aviso" in config_checker._check_permissions()[0]) is warns


def test_reader_rejects_pipes_and_huge_files(tmp_path):
    os.mkfifo(tmp_path / "t.py")
    result = CodeReaderTool().execute(file_path=str(tmp_path / "t.py"), code_directory=str(tmp_path))
    assert not result.success and "regular" in result.content
    (tmp_path / "g.py").write_text("x" * 2_000_000)
    result = CodeReaderTool().execute(file_path=str(tmp_path / "g.py"), code_directory=str(tmp_path))
    assert not result.success and "demasiado grande" in result.content
