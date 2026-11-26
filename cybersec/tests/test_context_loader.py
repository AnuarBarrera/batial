import pytest
from cybersec.application.context_loader import (
    load_project_context, load_exceptions, MAX_CHARS_PER_FILE,
    format_context_notes, write_context_notes, CONTEXT_NOTES_FILENAME,
)


def test_load_project_context_returns_empty_when_no_dir():
    assert load_project_context(None) == ""


def test_load_project_context_returns_empty_when_no_files(tmp_path):
    assert load_project_context(str(tmp_path)) == ""


def test_load_project_context_reads_claude_md(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("# Arquitectura\nUsamos Django con multi-tenant.")
    result = load_project_context(str(tmp_path))
    assert "CONTEXTO DEL PROYECTO" in result
    assert "CLAUDE.md" in result
    assert "multi-tenant" in result


def test_load_project_context_reads_multiple_files(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("contexto claude")
    (tmp_path / "GEMINI.md").write_text("contexto gemini")
    result = load_project_context(str(tmp_path))
    assert "CLAUDE.md" in result
    assert "GEMINI.md" in result
    assert "contexto claude" in result
    assert "contexto gemini" in result


def test_load_project_context_ignores_missing_files(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("solo claude")
    result = load_project_context(str(tmp_path))
    assert "GEMINI.md" not in result
    assert "solo claude" in result


def test_load_project_context_truncates_large_files(tmp_path):
    (tmp_path / "CLAUDE.md").write_text("x" * (MAX_CHARS_PER_FILE + 500))
    result = load_project_context(str(tmp_path))
    assert "truncado" in result


def test_load_exceptions_returns_empty_when_no_sources():
    assert load_exceptions(None, None) == ""


def test_load_exceptions_reads_exceptions_file(tmp_path):
    f = tmp_path / "host-exceptions.md"
    f.write_text("## Puerto 8000\n**Razón:** Servicio LAN interno")
    result = load_exceptions(None, str(f))
    assert "HALLAZGOS DE SEGURIDAD ACEPTADOS" in result
    assert "Puerto 8000" in result


def test_load_exceptions_reads_cybersec_exceptions_from_code_dir(tmp_path):
    (tmp_path / ".cybersec-exceptions.md").write_text("## CSP unsafe-inline\n**Razón:** Templates inline")
    result = load_exceptions(str(tmp_path), None)
    assert "CSP unsafe-inline" in result


def test_load_exceptions_merges_both_sources(tmp_path):
    host_file = tmp_path / "host.md"
    host_file.write_text("## Puerto 8000\nServicio LAN")
    (tmp_path / ".cybersec-exceptions.md").write_text("## CSP unsafe\nTemplates inline")
    result = load_exceptions(str(tmp_path), str(host_file))
    assert "Puerto 8000" in result
    assert "CSP unsafe" in result


def test_load_exceptions_returns_empty_when_files_missing(tmp_path):
    assert load_exceptions(str(tmp_path), str(tmp_path / "no-existe.md")) == ""


def test_format_context_notes_returns_empty_string_for_no_notes():
    assert format_context_notes([]) == ""


def test_format_context_notes_formats_bullets():
    result = format_context_notes(["Corre en Docker.", "Ambiente de desarrollo."])
    assert result == "- Corre en Docker.\n- Ambiente de desarrollo."


def test_write_context_notes_returns_none_without_code_directory():
    assert write_context_notes(None, ["nota"]) is None


def test_write_context_notes_writes_placeholder_when_no_notes(tmp_path):
    path = write_context_notes(str(tmp_path), [])
    assert path == str(tmp_path / CONTEXT_NOTES_FILENAME)
    content = (tmp_path / CONTEXT_NOTES_FILENAME).read_text()
    assert "sin notas registradas en esta corrida" in content


def test_write_context_notes_writes_bullets_and_returns_path(tmp_path):
    path = write_context_notes(str(tmp_path), ["Corre en Docker.", "Ambiente de desarrollo."])
    assert path == str(tmp_path / CONTEXT_NOTES_FILENAME)
    content = (tmp_path / CONTEXT_NOTES_FILENAME).read_text()
    assert "- Corre en Docker." in content
    assert "- Ambiente de desarrollo." in content


def test_write_context_notes_overwrites_previous_content(tmp_path):
    write_context_notes(str(tmp_path), ["nota vieja"])
    write_context_notes(str(tmp_path), [])
    content = (tmp_path / CONTEXT_NOTES_FILENAME).read_text()
    assert "nota vieja" not in content
    assert "sin notas registradas en esta corrida" in content


# ---------------------------------------------------------------------------
# Task 5: rutas de artifacts fuera del target (modo Compose)
# ---------------------------------------------------------------------------


from unittest.mock import patch


def test_write_context_notes_writes_to_artifact_dir_when_configured(tmp_path):
    artifact_dir = tmp_path / "artifacts"
    with patch("cybersec.application.context_loader.config.CYBERSEC_ARTIFACTS_DIR",
               str(artifact_dir)):
        path = write_context_notes("/workspace/target", ["Corre en Docker."])
        assert path == str(artifact_dir / CONTEXT_NOTES_FILENAME)
        content = (artifact_dir / CONTEXT_NOTES_FILENAME).read_text()
        assert "Corre en Docker." in content
        # No debe escribir en el target read-only
        assert not (tmp_path / "target" / CONTEXT_NOTES_FILENAME).exists()


def test_write_context_notes_writes_to_code_dir_when_no_artifact_dir(tmp_path):
    with patch("cybersec.application.context_loader.config.CYBERSEC_ARTIFACTS_DIR",
               "./artifacts"):
        path = write_context_notes(str(tmp_path), ["nota normal"])
        assert path == str(tmp_path / CONTEXT_NOTES_FILENAME)
        content = (tmp_path / CONTEXT_NOTES_FILENAME).read_text()
        assert "nota normal" in content


def test_write_context_notes_returns_none_when_no_code_dir_and_no_artifact_dir():
    with patch("cybersec.application.context_loader.config.CYBERSEC_ARTIFACTS_DIR",
               "./artifacts"):
        assert write_context_notes(None, ["nota"]) is None
