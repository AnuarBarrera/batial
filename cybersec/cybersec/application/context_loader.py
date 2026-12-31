import os
import tempfile
from pathlib import Path
from cybersec import config
from cybersec.infrastructure.redaction import redact_for_scan

CONTEXT_FILES = ["CLAUDE.md", "GEMINI.md", "AGENTS.md", "memory.md"]
EXCEPTIONS_FILENAME = ".cybersec-exceptions.md"
MAX_CHARS_PER_FILE = 6000
MAX_CONTEXT_BYTES = 1_048_576


def _readable(path: Path, base: Path) -> bool:
    """El destino real debe ser otro Markdown del repo: un enlace podría llevar a .env o salir del repo."""
    real = path.resolve()
    return (real.is_file() and real.is_relative_to(base.resolve())
            and real.suffix.lower() == ".md" and not real.name.lower().startswith(".env"))


def load_project_context(code_directory: str | None) -> str:
    if not code_directory:
        return ""
    base = Path(code_directory)
    sections = []
    for filename in CONTEXT_FILES:
        path = base / filename
        if not _readable(path, base):
            continue
        with path.open("rb") as f:
            raw = f.read(MAX_CONTEXT_BYTES)
        content = redact_for_scan(path, raw.decode("utf-8", errors="replace")).strip()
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


def read_exceptions(exceptions_file: str | None) -> str:
    """Solo el archivo que indica quien ejecuta: un repo no puede aceptar sus propios hallazgos."""
    path = Path(exceptions_file) if exceptions_file else None
    return path.read_text(errors="replace").strip() if path and path.exists() else ""


def load_exceptions(exceptions_file: str | None) -> str:
    content = read_exceptions(exceptions_file)
    if not content:
        return ""
    return (
        "HALLAZGOS DE SEGURIDAD ACEPTADOS FORMALMENTE (revisados y aprobados):\n"
        "Si detectas alguno de estos hallazgos, inclúyelo en HALLAZGOS_JSON con "
        '"status": "accepted" y "accepted_reason" con la razón copiada textualmente. '
        "No lo incluyas en PRÓXIMOS PASOS.\n\n"
        + content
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
    # Reemplazar en vez de escribir: un enlace plantado en el repo llevaría a otro archivo. Queda en 0600.
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=CONTEXT_NOTES_FILENAME)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.replace(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise
    return str(path)
