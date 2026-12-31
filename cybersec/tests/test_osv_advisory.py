from unittest.mock import Mock, patch

from cybersec.infrastructure.tools.osv_advisory import OsvAdvisoryTool, OsvManifestAdvisoryTool


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_osv_advisory_queries_package_version_and_returns_source_evidence(mock_post):
    mock_response = Mock()
    mock_response.raise_for_status.return_value = None
    mock_response.json.return_value = {
        "vulns": [{
            "id": "GHSA-example-1234-5678",
            "summary": "Example vulnerability",
            "details": "Affected package details.",
            "modified": "2026-11-01T00:00:00Z",
            "affected": [{
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}],
                "ecosystem_specific": {"affected_functions": ["example.run"]},
            }],
            "references": [{"type": "ADVISORY", "url": "https://example.invalid/advisory"}],
        }]
    }
    mock_post.return_value = mock_response

    result = OsvAdvisoryTool().execute(package="demo-lib", ecosystem="PyPI", version="1.2.3")

    mock_post.assert_called_once_with(
        "https://api.osv.dev/v1/query",
        json={"package": {"name": "demo-lib", "ecosystem": "PyPI"}, "version": "1.2.3"},
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        timeout=15,
    )
    assert result.success is True
    assert "GHSA-example-1234-5678" in result.content
    assert "fixed: 2.0.0" in result.content
    assert "https://example.invalid/advisory" in result.content
    assert result.metadata["source"] == "OSV.dev"
    assert result.metadata["package"] == {"name": "demo-lib", "ecosystem": "PyPI", "version": "1.2.3"}


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_osv_advisory_collapses_records_that_share_a_cve_alias(mock_post):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": [
        {"id": "GHSA-example-1234-5678", "aliases": ["CVE-2026-0001"], "summary": "Same advisory", "affected": []},
        {"id": "PYSEC-2026-1", "aliases": ["CVE-2026-0001", "GHSA-example-1234-5678"], "summary": "Same advisory", "affected": []},
    ]}
    mock_post.return_value = response

    result = OsvAdvisoryTool().execute(package="demo-lib", ecosystem="PyPI", version="1.2.3")

    assert result.metadata["count"] == 1
    assert "(1)" in result.content
    assert "PYSEC-2026-1" in result.content


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_osv_advisory_reports_no_known_results_without_claiming_package_safety(mock_post):
    mock_response = Mock()
    mock_response.raise_for_status.return_value = None
    mock_response.json.return_value = {"vulns": []}
    mock_post.return_value = mock_response

    result = OsvAdvisoryTool().execute(package="demo-lib", ecosystem="PyPI", version="9.9.9")

    assert result.success is True
    assert "no devolvió advisories" in result.content
    assert "no demuestra que el paquete sea seguro" in result.content
    assert result.metadata["count"] == 0


def test_osv_advisory_rejects_missing_version_without_network_call():
    with patch("cybersec.infrastructure.tools.osv_advisory.requests.post") as mock_post:
        result = OsvAdvisoryTool().execute(package="demo-lib", ecosystem="PyPI", version=" ")

    mock_post.assert_not_called()
    assert result.success is False
    assert "version" in result.content.lower()


def test_osv_advisory_rejects_manifest_name_and_latest_without_network_call():
    with patch("cybersec.infrastructure.tools.osv_advisory.requests.post") as mock_post:
        result = OsvAdvisoryTool().execute(package="requirements.txt", ecosystem="PyPI", version="latest")

    mock_post.assert_not_called()
    assert result.success is False
    assert "versión exacta" in result.content


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_manifest_advisory_reads_exact_pins_and_queries_osv(mock_post, tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("Flask==2.2.2\nrequests>=2.0\n# comments do not count\n")
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": []}
    mock_post.return_value = response

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(manifest), code_directory=str(tmp_path),
    )

    assert result.success is True
    assert result.metadata["queried"] == 1
    assert result.metadata["skipped_lines"] == [2]
    mock_post.assert_called_once_with(
        "https://api.osv.dev/v1/query",
        json={"package": {"name": "Flask", "ecosystem": "PyPI"}, "version": "2.2.2"},
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        timeout=15,
    )


def test_manifest_advisory_rejects_path_outside_target(tmp_path):
    base = tmp_path / "target"
    base.mkdir()
    outside = tmp_path / "requirements.txt"
    outside.write_text("Flask==2.2.2\n")

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(outside), code_directory=str(base),
    )

    assert result.success is False
    assert "fuera" in result.content


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post", side_effect=TimeoutError("late"))
def test_osv_advisory_handles_unavailable_source_without_fabricating_findings(mock_post):
    result = OsvAdvisoryTool().execute(package="demo-lib", ecosystem="PyPI", version="1.0.0")

    assert result.success is False
    assert "OSV.dev no respondió" in result.content
    assert result.metadata["source"] == "OSV.dev"


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_manifest_advisories_reads_requirements_lock_exact_pins(mock_post, tmp_path):
    manifest = tmp_path / "requirements-lock.txt"
    manifest.write_text(
        "# lockfile generado\n"
        "Flask==2.2.2\n"
        "requests[security]==2.25.0\n"
        "\n"
        "uvicorn==0.30.0  # via app\n"
    )
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": []}
    mock_post.return_value = response

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(manifest), code_directory=str(tmp_path),
    )

    assert result.success is True
    assert result.metadata["queried"] == 3
    assert result.metadata["skipped_lines"] == []
    assert result.metadata["coverage_status"] == "complete"
    assert result.metadata["manifest"].endswith("requirements-lock.txt")
    queried = {(p["package"], p["version"], p["line"]) for p in result.metadata["queried_packages"]}
    assert queried == {("Flask", "2.2.2", 2), ("requests", "2.25.0", 3), ("uvicorn", "0.30.0", 5)}
    assert mock_post.call_count == 3


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_manifest_advisories_marks_unsupported_lines_partial(mock_post, tmp_path):
    manifest = tmp_path / "requirements-dev.txt"
    manifest.write_text(
        "Flask==2.2.2\n"
        "requests>=2.0\n"
        "-r other.txt\n"
        "git+https://example.invalid/repo.git\n"
        "urllib3==1.26.5; python_version < '3.10'\n"
        "not a requirement line at all\n"
    )
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": []}
    mock_post.return_value = response

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(manifest), code_directory=str(tmp_path),
    )

    assert result.metadata["queried"] == 2  # el marcador no impide consultar la versión
    assert result.metadata["skipped_lines"] == [2, 3, 4, 6]
    assert result.metadata["coverage_status"] == "partial"
    assert mock_post.call_count == 2
    assert "omitidas" in result.content or "skipped" in result.content.lower() or "partial" in result.content.lower()


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_manifest_advisories_complete_coverage_when_all_pins_exact(mock_post, tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("Flask==2.2.2\nrequests==2.31.0\n")
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": []}
    mock_post.return_value = response

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(manifest), code_directory=str(tmp_path),
    )

    assert result.metadata["coverage_status"] == "complete"
    assert result.metadata["skipped_lines"] == []


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post")
def test_osv_advisories_deduplicates_aliases_preserving_ids(mock_post):
    response = Mock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"vulns": [
        {"id": "GHSA-aaaa-bbbb-cccc", "aliases": ["CVE-2026-1111"], "summary": "Same issue",
         "modified": "2026-01-01T00:00:00Z",
         "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                       "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
         "references": [{"type": "ADVISORY", "url": "https://example.invalid/a"}]},
        {"id": "PYSEC-2026-99", "aliases": ["CVE-2026-1111", "GHSA-aaaa-bbbb-cccc"], "summary": "Same issue",
         "modified": "2026-02-01T00:00:00Z",
         "affected": [{"package": {"name": "demo", "ecosystem": "PyPI"},
                       "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}],
         "references": [{"type": "ADVISORY", "url": "https://example.invalid/b"}]},
    ]}
    mock_post.return_value = response

    result = OsvAdvisoryTool().execute(package="demo", ecosystem="PyPI", version="1.0.0")

    advisories = result.metadata["advisories"]
    assert len(advisories) == 1
    record = advisories[0]
    assert result.metadata["count"] == 1
    assert "PYSEC-2026-99" in record["aliases"] or record["id"] == "PYSEC-2026-99"
    assert set(record["aliases"]) | {record["id"]} >= {"CVE-2026-1111", "GHSA-aaaa-bbbb-cccc", "PYSEC-2026-99"}
    assert record["affected_ranges"]
    assert record["references"]


def test_manifest_advisories_rejects_path_escape_and_symlink(tmp_path):
    base = tmp_path / "target"
    base.mkdir()
    outside = tmp_path / "requirements.txt"
    outside.write_text("Flask==2.2.2\n")

    dotdot = base / ".." / "requirements.txt"
    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(dotdot), code_directory=str(base),
    )
    assert result.success is False

    link = base / "requirements-link.txt"
    link.symlink_to(outside)
    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(link), code_directory=str(base),
    )
    assert result.success is False
    assert "fuera" in result.content


@patch("cybersec.infrastructure.tools.osv_advisory.requests.post", side_effect=TimeoutError("late"))
def test_manifest_advisories_osv_failure_is_not_clean_result(mock_post, tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("Flask==2.2.2\n")

    result = OsvManifestAdvisoryTool().execute(
        manifest_path=str(manifest), code_directory=str(tmp_path),
    )

    assert result.success is False
    assert result.metadata["coverage_status"] == "partial"
    assert result.metadata["queried_packages"][0]["success"] is False
    assert "sin advisories" not in result.content.lower()
