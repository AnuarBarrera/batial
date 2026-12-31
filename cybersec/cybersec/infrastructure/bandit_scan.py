"""bandit con salida estructurada y fallos visibles (sin bandit no hay "todo limpio")."""
import json
import subprocess
import sys
from pathlib import Path

from cybersec.infrastructure.redaction import redact_bandit

BATCH = 200


def scan_python(root, paths) -> tuple[list[dict], dict[str, str]]:
    """Devuelve (hallazgos, archivos que no se pudieron analizar)."""
    root, found, failed = Path(root).resolve(), [], {}
    python = [p for p in paths if p.endswith(".py")]
    for i in range(0, len(python), BATCH):
        batch = python[i:i + BATCH]
        try:
            # -I y cwd=/ evitan que Python importe módulos del repo analizado.
            run = subprocess.run([sys.executable, "-I", "-m", "bandit", "-q", "-f", "json",
                                  *(str(root / p) for p in batch)],
                                 capture_output=True, text=True, timeout=300, cwd="/")
            data = json.loads(run.stdout)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            failed.update({p: f"bandit no terminó: {type(exc).__name__}" for p in batch})
            continue
        for e in data.get("errors", []):
            failed[Path(e["filename"]).relative_to(root).as_posix()] = f"bandit: {e.get('reason', 'error')}"
        for r in data.get("results", []):
            cwe = (r.get("issue_cwe") or {}).get("id")
            found.append({"path": Path(r["filename"]).relative_to(root).as_posix(), "line": r["line_number"],
                          "title": f"{r['test_id']} {redact_bandit(r['test_id'], r['issue_text'])}", "severity": r["issue_severity"].capitalize(),
                          "cwe": f"CWE-{cwe}" if cwe else "", "source": "bandit"})
    return found, failed
