# cybersec/tests/test_static_analyzer.py
import json
import subprocess

import pytest
from unittest.mock import patch, MagicMock
from cybersec.infrastructure.tools.static_analyzer import StaticAnalyzerTool, _tracked_files

BANDIT_JSON_WITH_ISSUES = json.dumps({"results": [
    {"filename": "app/utils.py", "issue_severity": "LOW", "test_id": "B311",
     "test_name": "blacklist", "issue_text": "Standard pseudo-random generators are not suitable "
     "for security/cryptographic purposes.", "line_number": 30},
    {"filename": "app/settings.py", "issue_severity": "HIGH", "test_id": "B105",
     "test_name": "hardcoded_password_string", "issue_text": "Possible hardcoded password: 'changeme'",
     "line_number": 12},
]})

BANDIT_JSON_NO_ISSUES = json.dumps({"results": []})


@pytest.fixture(autouse=True)
def _python_file(tmp_path):
    (tmp_path / "x.py").write_text("x = 1\n")


def test_name():
    assert StaticAnalyzerTool().name == "scan_code_security"


def test_requires_directory():
    r = StaticAnalyzerTool().execute()
    assert r.success is False


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_finds_issues_sorted_by_severity(mock_run, tmp_path):
    mock_run.return_value = MagicMock(returncode=1, stdout=BANDIT_JSON_WITH_ISSUES, stderr="")
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert r.success is True
    assert "B105" in r.content
    assert "hardcoded_password_string" in r.content
    assert r.content.index("B105") < r.content.index("B311")


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_no_issues(mock_run, tmp_path):
    mock_run.return_value = MagicMock(returncode=0, stdout=BANDIT_JSON_NO_ISSUES, stderr="")
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert r.success is True
    assert "sin hallazgos" in r.content.lower()


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_missing_bandit_is_not_reported_as_clean(mock_run, tmp_path):
    mock_run.side_effect = FileNotFoundError()
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert r.success is False
    assert "bandit" in r.content.lower()


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_invalid_json_returns_error(mock_run, tmp_path):
    mock_run.return_value = MagicMock(returncode=1, stdout="not json", stderr="boom")
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert r.success is False


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_annotates_untracked_files_in_git_repo(mock_run, tmp_path):
    (tmp_path / "tracked.py").write_text("x = 1")
    (tmp_path / "scratch.py").write_text("y = 2")

    def fake_run(cmd, **kwargs):
        if "bandit" in cmd:
            results = [
                {"filename": str(tmp_path / "tracked.py"), "issue_severity": "LOW", "test_id": "B311",
                 "test_name": "blacklist", "issue_text": "y", "line_number": 1},
                {"filename": str(tmp_path / "scratch.py"), "issue_severity": "LOW", "test_id": "B311",
                 "test_name": "blacklist", "issue_text": "y", "line_number": 1},
            ]
            return MagicMock(returncode=1, stdout=json.dumps({"results": results}), stderr="")
        if cmd[0] == "git":
            return MagicMock(returncode=0, stdout="tracked.py\n", stderr="")
        raise AssertionError(f"comando inesperado: {cmd}")

    mock_run.side_effect = fake_run
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert r.success is True
    tracked_line = next(l for l in r.content.splitlines() if "tracked.py" in l)
    scratch_line = next(l for l in r.content.splitlines() if "scratch.py" in l)
    assert "NO TRACKEADO" not in tracked_line
    assert "NO TRACKEADO" in scratch_line


@patch("cybersec.infrastructure.tools.static_analyzer.subprocess.run")
def test_truncates_results_beyond_max(mock_run, tmp_path):
    results = [
        {"filename": f"f{i}.py", "issue_severity": "LOW", "test_id": "B311",
         "test_name": "blacklist", "issue_text": "y", "line_number": i}
        for i in range(230)
    ]
    mock_run.return_value = MagicMock(returncode=1, stdout=json.dumps({"results": results}), stderr="")
    r = StaticAnalyzerTool().execute(directory=str(tmp_path))
    assert "omitidos" in r.content


def test_git_config_of_the_analyzed_repo_cannot_run_programs(tmp_path):
    repo, mark, hook = tmp_path / "repo", tmp_path / "marca", tmp_path / "hook.sh"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    git = ["git", "-C", str(repo)]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "a.py"], check=True)
    hook.write_text(f"#!/bin/sh\ntouch '{mark}'\n")
    hook.chmod(0o755)
    subprocess.run([*git, "config", "core.fsmonitor", str(hook)], check=True)
    assert _tracked_files(str(repo)) == {"a.py"}
    assert not mark.exists()
