"""Inventario completo de un repo: todo archivo queda como revisable, omitido o fallido.

No hay tope de cantidad y nada se descarta en silencio: lo omitido lleva su motivo.
"""
import ast
import fnmatch
import hashlib
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from cybersec.infrastructure.tools.code_reader import EXCLUDED_DIRS

MAX_BYTES = 2_000_000
CHUNK_CHARS = 4500
FUNCTION_CHARS = 12_000  # una función más larga que CHUNK_CHARS viaja entera hasta este tope
SOURCE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".vue", ".svelte", ".go", ".rb", ".php", ".java",
    ".kt", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".swift", ".scala", ".sh", ".bash", ".sql", ".html",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".tf", ".xml", ".gradle", ".properties",
}
SOURCE_NAMES = ("dockerfile*", "makefile", "jenkinsfile", "caddyfile", ".env*", "*.dockerfile", "procfile")
LOCK_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "composer.lock"}


@dataclass
class Inventory:
    files: dict[str, str] = field(default_factory=dict)    # ruta relativa -> sha256
    skipped: dict[str, str] = field(default_factory=dict)  # ruta -> motivo
    failed: dict[str, str] = field(default_factory=dict)   # ruta -> motivo


@dataclass
class Chunk:
    start_line: int
    end_line: int
    text: str


def _is_source(name: str) -> bool:
    low = name.lower()
    return Path(low).suffix in SOURCE_EXTENSIONS or any(fnmatch.fnmatch(low, p) for p in SOURCE_NAMES)


def is_excluded(rel: str, patterns) -> bool:
    return any(rel == p.rstrip("/") or rel.startswith(p.rstrip("/") + "/") or fnmatch.fnmatch(rel, p)
               for p in patterns)


def build_inventory(root, exclude=()) -> Inventory:
    root, inv = Path(root), Inventory()

    def on_error(exc: OSError) -> None:
        inv.failed[os.path.relpath(exc.filename or str(root), root)] = f"no se pudo abrir: {type(exc).__name__}"

    for current, dirs, names in os.walk(root, onerror=on_error):
        base = Path(current)
        keep = []
        for d in sorted(dirs):
            rel = (base / d).relative_to(root).as_posix()
            if d in EXCLUDED_DIRS:
                inv.skipped[rel + "/"] = "dependencias o generado"
            elif is_excluded(rel, exclude):
                inv.skipped[rel + "/"] = "excluido por el usuario"
            elif (base / d).is_symlink():
                inv.skipped[rel + "/"] = "enlace simbólico"
            elif (base / d / ".git").is_file():
                inv.skipped[rel + "/"] = "worktree o submódulo: revísalo por separado"
            else:
                keep.append(d)
        dirs[:] = keep
        for name in sorted(names):
            path = base / name
            rel = path.relative_to(root).as_posix()
            if is_excluded(rel, exclude):
                inv.skipped[rel] = "excluido por el usuario"
            elif path.is_symlink():
                inv.skipped[rel] = "enlace simbólico"
            elif name in LOCK_NAMES:
                inv.skipped[rel] = "archivo de bloqueo: usa el análisis de dependencias"
            elif not _is_source(name):
                inv.skipped[rel] = "no es código ni configuración"
            elif not path.is_file():
                inv.skipped[rel] = "no es un archivo regular"
            elif not rel.isprintable() or any(c in rel for c in '"<>'):
                inv.failed[ascii(rel)] = "nombre de archivo no admitido"
            else:
                try:
                    if path.stat().st_size > MAX_BYTES:
                        inv.failed[rel] = f"supera {MAX_BYTES:,} bytes"
                    else:
                        inv.files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
                except OSError as exc:
                    inv.failed[rel] = f"no se pudo leer: {type(exc).__name__}"
    return inv


def _python_starts(text: str) -> set[int] | None:
    """Líneas donde empieza una sentencia del módulo o un método (con sus decoradores)."""
    try:
        body = ast.parse(text).body
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    nodes = list(body)
    for node in body:
        if isinstance(node, ast.ClassDef):
            nodes += [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
    return {min([n.lineno, *(d.lineno for d in getattr(n, "decorator_list", []))]) for n in nodes}


def block_starts(lines: list[str]) -> set[int]:
    """Otros lenguajes: texto sin sangría después de una línea en blanco."""
    return {n for n, line in enumerate(lines, 1)
            if n > 1 and not lines[n - 2].strip() and line[:1].strip() and line[0] not in ")]}"}


def split_chunks(text: str, path: str = "", limit: int = CHUNK_CHARS) -> list[Chunk]:
    """Agrupa funciones y bloques completos sin perder texto; solo corta los que superan FUNCTION_CHARS."""
    lines = text.splitlines(keepends=True)
    # ast solo cuenta \n; con otros saltos de línea sus números no coinciden con los nuestros.
    same_numbering = len(lines) == text.count("\n") + (not text.endswith("\n"))
    starts = _python_starts(text) if path.endswith(".py") and same_numbering else None
    if starts is None:
        starts = block_starts(lines)
    edges = sorted({1, *starts}) + [len(lines) + 1]
    chunks: list[Chunk] = []
    open_chunk = False  # el último fragmento admite más bloques
    for start, stop in zip(edges, edges[1:]):
        block = "".join(lines[start - 1:stop - 1])
        if not block:
            continue
        if open_chunk and len(chunks[-1].text) + len(block) <= limit:
            chunks[-1] = Chunk(chunks[-1].start_line, stop - 1, chunks[-1].text + block)
        elif len(block) <= FUNCTION_CHARS and (starts or len(block) <= limit):
            chunks.append(Chunk(start, stop - 1, block))
            open_chunk = True
        else:
            chunks += [Chunk(c.start_line + start - 1, c.end_line + start - 1, c.text) for c in _split_lines(block, limit)]
            open_chunk = False
    return chunks


def _split_lines(text: str, limit: int) -> list[Chunk]:
    """Parte por líneas; una línea más larga que el límite se corta sin perder texto."""
    chunks, buf, size, start, line = [], [], 0, 1, 0
    for line, raw in enumerate(text.splitlines(keepends=True), 1):
        for i in range(0, len(raw), limit):
            piece = raw[i:i + limit]
            if buf and size + len(piece) > limit:
                chunks.append(Chunk(start, line if i else line - 1, "".join(buf)))
                buf, size, start = [], 0, line
            buf.append(piece)
            size += len(piece)
    if buf:
        chunks.append(Chunk(start, line, "".join(buf)))
    return chunks


_TEST_PATH = re.compile(r"(?:^|/)(?:tests?|__tests__|specs?|fixtures)/|(?:^|/)(?:test_[^/]*|conftest\.py)$|"
                        r"(?:_test|\.test|\.spec)\.\w+$", re.I)


def is_test_path(rel: str) -> bool:
    return bool(_TEST_PATH.search(rel))


def git_tracked(root) -> set[str] | None:
    """Rutas versionadas, o None si no se puede saber."""
    try:
        # Sin fsmonitor: la configuración del repo analizado no debe ejecutar programas.
        run = subprocess.run(["git", "-c", "core.fsmonitor=false", "-C", str(root), "ls-files", "-z"],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return set(run.stdout.split("\0")) - {""} if run.returncode == 0 else None
