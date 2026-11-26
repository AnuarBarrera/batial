from pathlib import Path
from cybersec import config

CONTEXT_FILES = ["CLAUDE.md", "GEMINI.md", "AGENTS.md", "memory.md"]
EXCEPTIONS_FILENAME = ".cybersec-exceptions.md"
MAX_CHARS_PER_FILE = 6000


def load_project_context(code_directory: str | None) -> str:
    if not code_directory:
        return ""
    base = Path(code_directory)
    sections = []
    for filename in CONTEXT_FILES:
        path = base / filename
        if not path.exists():
            continue
        content = path.read_text(errors="replace").strip()
        if not content:
            continue
        if len(content) > MAX_CHARS_PER_FILE:
            content = content[:MAX_CHARS_PER_FILE] + "\n\n[... truncado ...]"
        sections.append(f"### {filename}\n{content}")
    if not sections:
        return ""
    return (
        "CONTEXTO DEL PROYECTO (arquitectura, decisiones de negocio, deuda técnica conocida):\n\n"
        + "\n\n".join(sections)
    )


def load_exceptions(code_directory: str | None, exceptions_file: str | None) -> str:
    sections = []
    if exceptions_file:
        path = Path(exceptions_file)
        if path.exists():
            content = path.read_text(errors="replace").strip()
            if content:
                sections.append(content)
    if code_directory:
        path = Path(code_directory) / EXCEPTIONS_FILENAME
        if path.exists():
            content = path.read_text(errors="replace").strip()
            if content:
                sections.append(content)
    if not sections:
        return ""
    return (
        "HALLAZGOS DE SEGURIDAD ACEPTADOS FORMALMENTE (revisados y aprobados):\n"
        "Si detectas alguno de estos hallazgos, inclúyelo en HALLAZGOS_JSON con "
        '"status": "accepted" y "accepted_reason" con la razón indicada. '
        "No lo incluyas en PRÓXIMOS PASOS.\n\n"
        + "\n\n".join(sections)
    )


CONTEXT_NOTES_FILENAME = ".cybersec-context.md"


def format_context_notes(notes: list[str]) -> str:
    return "\n".join(f"- {note}" for note in notes)


def _artifact_dir() -> Path | None:
    """Directorio de artifacts configurado (Compose) o None."""
    artifacts_dir = config.CYBERSEC_ARTIFACTS_DIR
    if not artifacts_dir or artifacts_dir == "./artifacts":
        return None
    return Path(artifacts_dir)


def write_context_notes(code_directory: str | None, notes: list[str]) -> str | None:
    """Escribe notas de contexto. En modo Compose (CYBERSEC_ARTIFACTS_DIR
    distinto del default ./artifacts), escribe fuera del target read-only."""
    if not code_directory and not _artifact_dir():
        return None
    body = format_context_notes(notes) if notes else "(sin notas registradas en esta corrida)"
    content = (
        "<!-- Generado automáticamente por cybersec scan. Se sobreescribe en cada corrida. -->\n"
        "# Contexto detectado por el agente\n\n" + body + "\n"
    )
    artifact_dir = _artifact_dir()
    if artifact_dir:
        artifact_dir.mkdir(parents=True, exist_ok=True)
        path = artifact_dir / CONTEXT_NOTES_FILENAME
    else:
        path = Path(code_directory) / CONTEXT_NOTES_FILENAME
    path.write_text(content, encoding="utf-8")
    return str(path)
