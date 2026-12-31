"""Busca en otros archivos el código que hace falta para resolver un fragmento en duda.

Trabaja por nombres, sin ejecutar nada: primero dónde se define cada nombre y
después quién lo usa. Es una ayuda aproximada; no sigue llamadas dinámicas.
"""
import ast
import re

from cybersec.infrastructure.inventory import block_starts, is_test_path

CONTEXT_CHARS = 12_000   # código adicional por fragmento en duda
CLASS_CHARS = 5_000      # una clase más larga se envía por métodos
MAX_DEFINITIONS = 3      # un nombre definido en más lugares no identifica nada
MAX_USERS = 2            # lugares que lo usan, por nombre
_NAME = re.compile(r"[A-Za-z_]\w*(?:\.\w+)*")
_DEFINES = re.compile(r"^\s*(?:export\s+|default\s+|public\s+|private\s+|static\s+|async\s+|pub\s+)*"
                      r"(?:function|class|const|let|var|def|func|fn|type|interface|struct)\s+(\w+)")


def names_in(text: str) -> list[str]:
    """Identificadores escritos en una explicación; descarta palabras corrientes."""
    return list(dict.fromkeys(n for n in _NAME.findall(text) if "_" in n or "." in n or re.search(r"[a-z][A-Z]", n)))


def _python_units(text: str):
    """(primera línea, última línea, nombres que define)"""
    def span(node):
        return min([node.lineno, *(d.lineno for d in getattr(node, "decorator_list", []))]), node.end_lineno

    lines = text.split("\n")
    for node in ast.parse(text).body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield *span(node), {node.name}
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            yield *span(node), {t.id for t in targets if isinstance(t, ast.Name)}
        elif isinstance(node, ast.ClassDef):
            start, end = span(node)
            # Las herramientas se piden por su atributo de clase: name = "read_code_snippet".
            names = {node.name} | {n.value.value for n in node.body if isinstance(n, ast.Assign)
                                   and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str)
                                   and any(isinstance(t, ast.Name) and t.id == "name" for t in n.targets)}
            methods = [n for n in node.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            if methods and len("\n".join(lines[start - 1:end])) > CLASS_CHARS:
                end = max(start, span(methods[0])[0] - 1)
            yield start, end, names
            for m in methods:
                yield *span(m), {m.name, f"{node.name}.{m.name}"}


def _units(path: str, text: str) -> list[tuple[int, int, set[str]]]:
    if path.endswith(".py"):
        try:
            return list(_python_units(text))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            pass
    lines = text.split("\n")
    edges = sorted({1, *block_starts(lines)}) + [len(lines) + 1]
    units = []
    for start, stop in zip(edges, edges[1:]):
        while stop - 1 > start and not lines[stop - 2].strip():
            stop -= 1
        units.append((start, stop - 1, {m.group(1) for m in map(_DEFINES.match, lines[start - 1:stop - 1]) if m}))
    return units


def related_code(names, files: dict[str, str], skip: tuple[str, int, int],
                 limit: int = CONTEXT_CHARS) -> list[tuple[str, int, int]]:
    """Lugares (ruta, primera línea, última línea) para esos nombres, sin pasar de limit caracteres."""
    units = [(path, start, end, defined) for path, text in files.items() if not is_test_path(path)
             for start, end, defined in _units(path, text)]
    split = {path: text.split("\n") for path, text in files.items()}
    definitions, users = [], []
    for name in names:
        parts = name.split(".")
        # Primero lo más específico: Clase.metodo antes que metodo.
        options = [".".join(parts[-2:]), *reversed(parts)] if len(parts) > 1 else parts
        for option in dict.fromkeys(options):
            found = [u[:3] for u in units if option in u[3]]
            if found and len(found) <= MAX_DEFINITIONS:
                definitions += found
                word = option.split(".")[0]  # de Clase.metodo interesa quién usa la clase
                pattern = re.compile(rf"\b{re.escape(word)}\b")
                called = [u[:3] for u in units if u[:3] not in found and word in files[u[0]]
                          and pattern.search("\n".join(split[u[0]][u[1] - 1:u[2]]))]
                users += called[:MAX_USERS]
                if "." in option:
                    break
    chosen, size = [], 0
    for path, start, end in [*definitions, *users]:
        length = len("\n".join(split[path][start - 1:end])) + 1
        repeated = any(p == path and a <= end and start <= b for p, a, b in [*chosen, skip])
        if not repeated and size + length <= limit:
            chosen.append((path, start, end))
            size += length
    return chosen
