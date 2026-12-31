import json
import os
from datetime import datetime, timezone
from pathlib import Path


class RunTracer:
    """Escribe un evento JSON por línea a un archivo, para diagnóstico de corridas del agente."""

    def __init__(self, path):
        # Contiene fragmentos del código: solo lo lee su dueño, y nunca se escribe a través de un enlace.
        fd = os.open(Path(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        os.fchmod(fd, 0o600)
        self._file = os.fdopen(fd, "w", encoding="utf-8")

    def record(self, event: str, **fields) -> None:
        entry = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **fields}
        self._file.write(json.dumps(entry, default=str, ensure_ascii=False) + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
