"""Puntos ciegos y fugas halladas por Muse Ember 1.1 en la versión local."""
import json
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from cybersec.application import context_loader
from cybersec.application.agent import SecurityAgent
from cybersec.application.context_loader import load_project_context, write_context_notes
from cybersec.application.review import ReviewEngine, ReviewState
from cybersec.cli import cli
from cybersec.domain.llm_adapter import Message, TokenUsage
from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter
from cybersec.infrastructure.local_ranker import LocalRanker
from cybersec.infrastructure.tools.code_reader import MAX_BYTES, CodeReaderTool, ListCodeFilesTool
from cybersec.infrastructure.tools.osv_advisory import OsvManifestAdvisoryTool
from cybersec.infrastructure.tools.static_analyzer import StaticAnalyzerTool

SECRET = "Ficticia99xyzw"


@pytest.mark.parametrize("name", ["Dockerfile", "Dockerfile.prod", "Containerfile", "llama.dockerfile", "llama.Dockerfile"])
def test_dockerfiles_are_listed_and_read_without_secrets(tmp_path, name):
    (tmp_path / name).write_text(f"FROM x\nENV DB_PASSWORD={SECRET}\nUSER app\n")
    listed = ListCodeFilesTool().execute(directory=str(tmp_path), code_directory=str(tmp_path))
    read = CodeReaderTool().execute(file_path=str(tmp_path / name), code_directory=str(tmp_path))
    assert name in listed.content
    assert read.success and "USER app" in read.content and SECRET not in read.content


def test_dockerfile_name_cannot_smuggle_another_file(tmp_path):
    (tmp_path / "llave.pem").write_text("x")
    (tmp_path / "Dockerfile").symlink_to(tmp_path / "llave.pem")
    assert not CodeReaderTool().execute(file_path=str(tmp_path / "Dockerfile"), code_directory=str(tmp_path)).success


def _bandit(tmp_path, results):
    (tmp_path / "x.py").write_text("x = 1\n")
    reply = MagicMock(returncode=1, stdout=json.dumps({"results": results}), stderr="")
    with patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run", return_value=reply):
        return StaticAnalyzerTool().execute(directory=str(tmp_path)).content


def _issue(tmp_path, file, line, sev="MEDIUM", rule="B108"):
    return {"filename": str(tmp_path / file), "line_number": line, "issue_severity": sev, "test_id": rule,
            "test_name": "t", "issue_text": "texto"}


def test_repeated_bandit_issues_do_not_hide_the_others(tmp_path):
    results = [_issue(tmp_path, "tests/test_a.py", n) for n in range(1, 200)]
    results += [_issue(tmp_path, f"app/m{n}.py", 7, rule="B608") for n in range(40)]
    out = _bandit(tmp_path, results)
    assert all(f"app/m{n}.py:7 " in out for n in range(40))
    assert out.index("app/m0.py") < out.index("tests/test_a.py")  # el código va antes que las pruebas
    assert out.count("tests/test_a.py") == 1 and "239 hallazgo(s)" in out and len(out) < 15_000


def test_bandit_output_is_still_bounded_and_says_what_is_missing(tmp_path):
    out = _bandit(tmp_path, [_issue(tmp_path, f"m{n}.py", 1, "LOW") for n in range(5000)])
    assert len(out) < 60_000 and "omitid" in out and "LOW: 4" in out


@pytest.mark.parametrize("host", ["169.254.169.254", "0.0.0.0", "240.0.0.1", "[fe80::1]", "[::]"])
def test_special_addresses_are_not_own_network(host):
    with pytest.raises(ValueError):
        OpenAICompatAdapter(f"http://{host}:8000", "m")
    with pytest.raises(ValueError):
        LocalRanker(f"http://{host}:8000")


def test_ranker_never_sees_secrets(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(f'DB_PASSWORD = "{SECRET}"\n\ndef f():\n    return 1\n')
    ranker = MagicMock()
    ranker.score.return_value = 0.5
    ReviewEngine(repo, ReviewState.load(tmp_path / "state.json", repo), ranker=ranker,
                 scanner=lambda root, paths: ([], {})).run()
    sent = [str(c) for c in ranker.score.call_args_list]
    assert sent and "def f" in "".join(sent) and SECRET not in "".join(sent)


def test_huge_context_and_manifest_are_not_loaded_whole(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("hola " * (MAX_BYTES // 2))
    (tmp_path / "requirements.txt").write_text("a==1.0\n" * (MAX_BYTES // 5))
    with patch.object(context_loader, "redact_for_scan", side_effect=lambda p, t: t) as seen:
        assert "truncado" in load_project_context(str(tmp_path))
    assert len(seen.call_args.args[1]) <= MAX_BYTES
    result = OsvManifestAdvisoryTool().execute(str(tmp_path / "requirements.txt"), code_directory=str(tmp_path))
    assert not result.success and result.metadata["coverage_status"] == "failed"


def test_notes_are_redacted_and_private(tmp_path, monkeypatch):
    monkeypatch.setattr("cybersec.config.CYBERSEC_ARTIFACTS_DIR", "./artifacts")
    agent = SecurityAgent(MagicMock(), {})
    agent._handle_note_context({"note": f'password = "{SECRET}" en app.py'})
    assert SECRET not in agent.context_notes[0] and "app.py" in agent.context_notes[0]
    victim = tmp_path / "otro"
    victim.write_text("datos")
    (tmp_path / ".cybersec-context.md").symlink_to(victim)
    written = write_context_notes(str(tmp_path), agent.context_notes)
    path = tmp_path / ".cybersec-context.md"
    assert written == str(path) and not path.is_symlink() and path.stat().st_mode & 0o777 == 0o600
    assert victim.read_text() == "datos" and sorted(p.name for p in tmp_path.iterdir()) == [".cybersec-context.md", "otro"]


@pytest.mark.parametrize("with_code", [True, False])
def test_default_types_include_code_when_there_is_a_code_dir(tmp_path, with_code):
    llm = MagicMock()
    llm.chat.side_effect = lambda *a, **k: Message(role="assistant", content="fin", token_usage=TokenUsage(1, 1))
    with patch("cybersec.cli._build_adapter", return_value=llm):
        result = CliRunner().invoke(cli, ["scan", "--adapter", "vertex",
                                          *(["--code-dir", str(tmp_path)] if with_code else [])])
    assert result.exit_code == 0, result.output
    line = next(x for x in result.output.splitlines() if "Análisis:" in x)
    assert ("code" in line) is with_code and all(t in line for t in ("network", "logs", "deps", "config"))
