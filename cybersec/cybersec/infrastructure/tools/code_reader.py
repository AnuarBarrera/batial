import os
from pathlib import Path
from cybersec.domain.tools import BaseTool, ToolResult
from cybersec.infrastructure.redaction import _is_dockerfile, _is_env_file, redact_for_scan

MAX_LINES = 1000
MAX_FILES = 500
MAX_BYTES = 1_048_576
ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".go", ".rb", ".php", ".java", ".sh",
                      ".yaml", ".yml", ".env", ".conf", ".cfg", ".ini", ".toml", ".md", ".txt"}
EXCLUDED_DIRS = {".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build", ".pytest_cache",
                  ".superpowers"}

def _is_allowed(path: Path) -> bool:
    return path.suffix.lower() in ALLOWED_EXTENSIONS or _is_env_file(path) or _is_dockerfile(str(path))


def _within_directory(path: Path, base_directory: str) -> bool:
    try:
        resolved = path.resolve()
        base = Path(base_directory).resolve()
    except OSError:
        return False
    return resolved.is_relative_to(base)


class CodeReaderTool(BaseTool):
    name = "read_code_snippet"

    def execute(self, file_path: str = "", code_directory: str = None, **kwargs) -> ToolResult:
        if not code_directory:
            return self._error("Falta code_directory: sin él no hay código dentro del alcance.")
        path = Path(file_path)
        if not _within_directory(path, code_directory):
            return self._error(f"Ruta fuera del directorio de código analizado: {file_path}")
        if not path.exists():
            return self._error(f"Archivo no existe: {file_path}")
        # Un enlace vale lo que vale su destino: notas.txt puede apuntar a .env.
        real = path.resolve()
        if not real.is_file():
            return self._error(f"No es un archivo regular: {file_path}")
        if not (_is_allowed(path) and _is_allowed(real)):
            return self._error(f"Extensión no permitida: {real.suffix}")
        try:
            if real.stat().st_size > MAX_BYTES:
                return self._error(f"Archivo demasiado grande (máximo {MAX_BYTES} bytes): {file_path}")
            with real.open("rb") as f:
                raw = f.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                return self._error(f"Archivo demasiado grande (máximo {MAX_BYTES} bytes): {file_path}")
            # Se oculta antes de truncar: un corte a mitad de una llave la dejaría irreconocible.
            lines = redact_for_scan(path, raw.decode("utf-8", errors="replace")).splitlines()
        except OSError as e:
            return self._error(f"Error leyendo {file_path}: {e}")

        truncated = len(lines) > MAX_LINES
        snippet = "\n".join(lines[:MAX_LINES])
        trunc_suffix = f"\n\n[archivo truncado — primeras {MAX_LINES} de {len(lines)} líneas]" if truncated else ""

        if _is_env_file(path) or _is_env_file(real):
            header = (f"# {file_path}\n"
                      "[valores de variables redactados — solo se muestran nombres de clave "
                      "y valores no sensibles (true/false, localhost, vacíos)]\n```env\n")
        else:
            ext = path.suffix.lstrip(".")
            header = f"# {file_path}\n```{ext}\n"

        content = f"{header}{snippet}{trunc_suffix}\n```"
        return ToolResult(
            content=content, tool_name=self.name, success=True,
            metadata={"file_path": str(path), "lines": len(lines), "truncated": truncated},
        )


class ListCodeFilesTool(BaseTool):
    name = "list_code_files"

    def execute(self, directory: str = "", code_directory: str = None, **kwargs) -> ToolResult:
        if not code_directory:
            return self._error("Falta code_directory: sin él no hay código dentro del alcance.")
        path = Path(directory)
        if not _within_directory(path, code_directory):
            return self._error(f"Directorio fuera del alcance analizado: {directory}")
        if not path.is_dir():
            return self._error(f"Directorio no existe: {directory}")

        files = []
        for root, dirs, filenames in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for filename in sorted(filenames):
                if _is_allowed(Path(filename)):
                    files.append(str(Path(root) / filename))
                    if len(files) >= MAX_FILES:
                        break
            if len(files) >= MAX_FILES:
                break

        if not files:
            return ToolResult(
                content=f"No se encontraron archivos de código relevantes en {directory}.",
                tool_name=self.name, success=True, metadata={"directory": directory, "count": 0},
            )

        content = "\n".join(files)
        if len(files) >= MAX_FILES:
            content += f"\n\n[lista truncada a {MAX_FILES} archivos]"
        return ToolResult(
            content=content, tool_name=self.name, success=True,
            metadata={"directory": directory, "count": len(files)},
        )
