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
def test_npm_audit_finds_cve(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=NPM_AUDIT_JSON, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["npm"])
    assert r.success is True
    assert "critical" in r.content.lower()

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_includes_vulnerability_description(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["pip"])
    assert "Proxy header leak" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_audit_includes_vulnerability_title(mock_run):
    mock_run.return_value = MagicMock(returncode=1, stdout=NPM_AUDIT_JSON, stderr="")
    r = DependencyCheckerTool().execute(package_managers=["npm"])
    assert "Proto Pollution" in r.content

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_audit_scopes_to_directory_containing_package_json(mock_run, tmp_path):
    nested = tmp_path / "sub" / "worker"
    nested.mkdir(parents=True)
    (nested / "package.json").write_text("{}")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "package.json").write_text("{}")
    mock_run.return_value = MagicMock(returncode=1, stdout=NPM_AUDIT_JSON, stderr="")

    r = DependencyCheckerTool().execute(package_managers=["npm"], code_directory=str(tmp_path))

    assert r.success is True
    mock_run.assert_called_once()
    assert mock_run.call_args.kwargs["cwd"] == str(nested)

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_npm_audit_reports_when_no_package_json_in_code_directory(mock_run, tmp_path):
    r = DependencyCheckerTool().execute(package_managers=["npm"], code_directory=str(tmp_path))
    assert r.success is True
    assert "no se encontró" in r.content.lower()
    mock_run.assert_not_called()

@patch("cybersec.infrastructure.tools.dep_checker.subprocess.run")
def test_pip_audit_scopes_to_requirements_file_in_code_directory(mock_run, tmp_path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.25.0\n")
    mock_run.return_value = MagicMock(returncode=1, stdout=PIP_AUDIT_JSON, stderr="")

    r = DependencyCheckerTool().execute(package_managers=["pip"], code_directory=str(tmp_path))

    assert r.success is True
    assert "CVE-2023-32681" in r.content
    called_cmd = mock_run.call_args.args[0]
    assert "-r" in called_cmd
    assert str(req) in called_cmd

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
