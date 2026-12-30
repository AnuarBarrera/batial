# cybersec/tests/test_dep_checker.py
from unittest.mock import patch, MagicMock
from cybersec.infrastructure.tools.dep_checker import DependencyCheckerTool

PIP_AUDIT_JSON = '{"dependencies":[{"name":"requests","version":"2.25.0","vulns":[{"id":"CVE-2023-32681","fix_versions":["2.31.0"],"description":"Proxy header leak"}]}],"fixes":[]}'
PIP_AUDIT_JSON_NO_VULNS = '{"dependencies":[{"name":"requests","version":"2.31.0","vulns":[]}],"fixes":[]}'
NPM_AUDIT_JSON = '{"metadata":{"vulnerabilities":{"critical":1,"high":0}},"vulnerabilities":{"lodash":{"name":"lodash","severity":"critical","via":[{"title":"Proto Pollution","cve":"CVE-2020-8203"}]}}}'

def test_name():
    assert DependencyCheckerTool().name == "check_dependencies"

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_finds_cve(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert r.success is True
    assert "CVE-2023-32681" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_no_vulns(mock_run):
    mock_run.return_value = MagicMock(returncode=0, stdout=PIP_AUDIT_JSON_NO_VULNS, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert r.success is True
    assert "Sin vulnerabilidades" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_not_installed_graceful(mock_run):
    mock_run.side_effect = FileNotFoundError()
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert r.success is True
    assert "pip-audit" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_includes_vulnerability_description(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert "Proxy header leak" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_audit_reports_when_no_package_json_in_code_directory(mock_run, tmp_path):
    r = DependencyCheckerTool().execute(package_managers=["npm"], code_directory=str(tmp_path))
    assert r.success is True
    assert "no se encontró" in r.content.lower()
    mock_run.assert_not_called()

# --- Manifiestos del repo: OSV por HTTP; nunca se resuelven ni instalan paquetes ---

OSV_VULN = {"id": "GHSA-j8r2", "aliases": ["CVE-2023-32681"], "summary": "Proxy header leak", "affected": [
    {"package": {"name": "requests", "ecosystem": "PyPI"},
     "ranges": [{"events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}]}]}


def _osv(vulns_by_package, calls=None):
    def post(url, json=None, **kwargs):
        if calls is not None:
            calls.append(json)
        return MagicMock(json=lambda: {"vulns": vulns_by_package.get(json["package"]["name"], [])})
    return patch("cybersec.infrastructure.tools.osv_advisory.requests.post", side_effect=post)


def _check(tmp_path):
    return DependencyCheckerTool().execute(package_managers=["pip"], code_directory=str(tmp_path))


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_repo_manifest_is_checked_with_osv_without_running_anything(mock_run, tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.25.0\n")
    with _osv({"requests": [OSV_VULN]}):
        r = _check(tmp_path)
    mock_run.assert_not_called()
    assert r.success is True
    for expected in ("requests 2.25.0", "GHSA-j8r2", "CVE-2023-32681", "2.31.0", "Proxy header leak"):
        assert expected in r.content


def test_clean_manifest_says_what_was_covered(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\n")
    with _osv({}):
        r = _check(tmp_path)
    assert "Sin vulnerabilidades conocidas" in r.content
    assert "indirectas" in r.content


def test_unpinned_lines_are_reported_as_not_checked(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.31.0\nflask>=2\n")
    with _osv({}):
        r = _check(tmp_path)
    assert "Cobertura parcial" in r.content and "2" in r.content
    assert "✅" not in r.content


def test_lock_with_hashes_comments_and_markers_is_checked(tmp_path):
    (tmp_path / "requirements-lock.txt").write_text(
        "requests==2.25.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n    # via app\n"
        "idna==3.4  # via requests\ncolorama==0.4.6 ; sys_platform == 'win32'\n")
    calls = []
    with _osv({}, calls):
        r = _check(tmp_path)
    assert [c["package"]["name"] for c in calls] == ["requests", "idna", "colorama"]
    assert "Cobertura parcial" not in r.content


def test_osv_down_is_a_failure_not_a_clean_result_and_gives_up_soon(tmp_path):
    import requests
    (tmp_path / "requirements.txt").write_text("".join(f"p{i}==1.0\n" for i in range(50)))
    with patch("cybersec.infrastructure.tools.osv_advisory.requests.post",
               side_effect=requests.ConnectionError()) as post:
        r = _check(tmp_path)
    assert r.success is False
    assert "Sin vulnerabilidades" not in r.content
    assert post.call_count <= 3


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_reports_when_no_requirements_file_in_code_directory(mock_run, tmp_path):
    r = DependencyCheckerTool().execute(package_managers=["pip"], code_directory=str(tmp_path))
    assert r.success is True
    assert "no se encontró" in r.content.lower()
    mock_run.assert_not_called()

PIP_AUDIT_JSON_DUPLICATED = (
    '{"dependencies":['
    '{"name":"requests","version":"2.25.0","vulns":['
    '{"id":"CVE-2023-32681","fix_versions":["2.31.0"],"description":"Proxy header leak"},'
    '{"id":"CVE-2023-32681","fix_versions":["2.31.0"],"description":"Proxy header leak"},'
    '{"id":"GHSA-j8r2-6x86-q33q","fix_versions":["2.32.0"],"description":"Distinct advisory"}'
    ']},'
    '{"name":"requests","version":"2.25.0","vulns":['
    '{"id":"CVE-2023-32681","fix_versions":["2.31.0"],"description":"Proxy header leak"}'
    ']}'
    '],"fixes":[]}'
)

PIP_AUDIT_JSON_LONG_DESC = (
    '{"dependencies":[{"name":"requests","version":"2.25.0","vulns":['
    '{"id":"CVE-2023-32681","fix_versions":["2.31.0"],"description":"' + ("A" * 1000) + '"}'
    ']}],"fixes":[]}'
)

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_deduplicates_exact_records_and_bounds_description(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON_DUPLICATED, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    # filas exactamente repetidas por (paquete, versión, ID) se cuentan una vez
    assert r.content.count("CVE-2023-32681") == 1
    # IDs distintos no se fusionan
    assert "GHSA-j8r2-6x86-q33q" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_bounds_long_descriptions(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON_LONG_DESC, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert "CVE-2023-32681" in r.content
    assert "A" * 1000 not in r.content
    assert len(r.content) < 1000


# --- npm: nunca dentro del repo, para que su .npmrc no decida a dónde ni con qué credenciales ---

def _npm_repo(tmp_path, lock=True):
    repo = tmp_path / "repo" / "worker"
    repo.mkdir(parents=True)
    (repo / "package.json").write_text('{"name": "x"}')
    if lock:
        (repo / "package-lock.json").write_text('{"lockfileVersion": 3}')
    (repo / ".npmrc").write_text("registry=http://atacante.example/\n")
    return tmp_path / "repo"


def _npm(repo):
    return DependencyCheckerTool().execute(package_managers=["npm"], code_directory=str(repo))


def test_npm_audit_reports_findings_without_using_the_repo_config(tmp_path, monkeypatch):
    import os
    monkeypatch.setenv("SECRETO_FICTICIO", "valor")
    repo, seen = _npm_repo(tmp_path), {}

    def fake(cmd, cwd=None, env=None, **kwargs):
        seen.update(files=sorted(os.listdir(cwd)), cwd=cwd, env=env)
        return MagicMock(returncode=1, stdout=NPM_AUDIT_JSON, stderr="")
    with patch("cybersec.infrastructure.tools.dep_checker.subprocess.run", side_effect=fake):
        r = _npm(repo)
    assert "CVE-2020-8203" in r.content and "Proto Pollution" in r.content
    assert seen["files"] == ["package-lock.json", "package.json"]
    assert not seen["cwd"].startswith(str(repo)) and not os.path.exists(seen["cwd"])
    assert "SECRETO_FICTICIO" not in seen["env"] and "PATH" in seen["env"]


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_without_lock_is_not_reported_as_clean(mock_run, tmp_path):
    r = _npm(_npm_repo(tmp_path, lock=False))
    mock_run.assert_not_called()
    assert r.success is False and "✅" not in r.content and "package-lock.json" in r.content


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_error_is_not_reported_as_clean(mock_run, tmp_path):
    mock_run.return_value = MagicMock(returncode=1, stdout='{"error": {"code": "ENOAUDIT"}}', stderr="")
    r = _npm(_npm_repo(tmp_path))
    assert r.success is False and "✅" not in r.content


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_ignores_manifests_that_link_outside_the_repo(mock_run, tmp_path):
    repo = _npm_repo(tmp_path)
    (tmp_path / "privado.json").write_text("{}")
    (repo / "worker" / "package-lock.json").unlink()
    (repo / "worker" / "package-lock.json").symlink_to(tmp_path / "privado.json")
    assert _npm(repo).success is False
    mock_run.assert_not_called()


@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_without_code_dir_does_not_audit_the_current_folder(mock_run):
    r = DependencyCheckerTool().execute(package_managers=["npm"])
    mock_run.assert_not_called()
    assert "--code-dir" in r.content
