#!/usr/bin/env python3
"""Controlled end-to-end trial of the BotPsy preflight against a real target.

Runs the bounded BotPsy worker (loopback llama.cpp) and then the existing
strong auditor over an explicitly authorized target. Read-only on the target:
nothing is executed from the target, no files are written into it, and no
context notes are persisted there. Artifacts go only to --output.

Usage:
    cybersec/venv/bin/python cybersec/benchmarks/botpsy-vuln-deps/run_real_batial.py \
        --target /path/to/target --output /path/to/output
"""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
CYBERSEC_ROOT = HERE.parents[1]
REPO_ROOT = CYBERSEC_ROOT.parent
sys.path.insert(0, str(CYBERSEC_ROOT))

LLAMA_SERVER = Path(os.environ.get("BOTPSY_LLAMA_SERVER", "/home/anuarbarrera/llama.cpp/build/bin/llama-server"))
GGUF = Path(os.environ.get("BOTPSY_GGUF", "/home/anuarbarrera/.cache/inference-lab/botpsy-router-test/botpsy-0.8b-q4_k_m-imat.gguf"))
PORT = int(os.environ.get("BOTPSY_PORT", "18097"))
MODEL_ID = os.environ.get("BOTPSY_MODEL", "qvac/BotPsy-0.8B-GGUFs:Q4_K_M")
VENV_BIN = CYBERSEC_ROOT / "venv" / "bin"


def _git_porcelain(target: Path) -> str:
    try:
        p = subprocess.run(["git", "-C", str(target), "status", "--porcelain"],
                           capture_output=True, text=True, timeout=30)
        return p.stdout if p.returncode == 0 else f"(git status falló rc={p.returncode})"
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return f"(git status no disponible: {exc})"


def _tool_versions() -> dict:
    versions = {}
    for name, cmd in (("bandit", ["bandit", "--version"]),
                      ("pip-audit", ["pip-audit", "--version"]),
                      ("osv.dev", ["api.osv.dev/v1/query"])):
        if cmd[0] == "api.osv.dev/v1/query":
            versions[name] = "OSV.dev REST (remoto, sin versión fija)"
            continue
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            versions[name] = (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr) else f"rc={p.returncode}"
        except FileNotFoundError:
            versions[name] = "no disponible"
    return versions


def run_trial(target: Path, output_dir: Path, adapter_name: str = "gemini",
              model: str = None, audit_model: str = None) -> dict:
    """Run worker + auditor against target. Read-only on target; artifacts to output_dir."""
    from cybersec import config
    from cybersec.cli import _build_adapter
    from cybersec.application.agent import SecurityAgent
    from cybersec.application.botpsy_worker import BotPsyWorker, format_evidence_block
    from cybersec.application.context_loader import load_project_context
    from cybersec.application.report import ReportGenerator, format_report_text
    from cybersec.domain.entities import ScanScope
    from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter
    from cybersec.infrastructure.tools.registry import get_registry

    target = target.resolve()
    if not target.is_dir():
        raise NotADirectoryError(f"Target no es un directorio: {target}")
    output_dir.mkdir(parents=True, exist_ok=True)
    target_before = _git_porcelain(target)
    started = datetime.now(timezone.utc)

    scope = ScanScope(target_host="localhost", code_directory=str(target),
                      analysis_types=["code", "deps"])

    botpsy_llm = OpenAICompatAdapter(
        base_url=f"http://127.0.0.1:{PORT}/v1", model=MODEL_ID,
    )
    worker_result = BotPsyWorker(botpsy_llm).run(scope)
    evidence_block = format_evidence_block(worker_result)

    llm = _build_adapter(adapter_name, model=model, temperature=0.0, top_k=1)
    if adapter_name == "gemini":
        audit_llm = _build_adapter("gemini", model=audit_model or config.GEMINI_AUDIT_MODEL,
                                   temperature=0.0, top_k=1)
        auditor_remote = True
    elif adapter_name == "vertex":
        audit_llm = _build_adapter("vertex", model=audit_model or config.GEMINI_VERTEX_AUDIT_MODEL,
                                   temperature=0.0, top_k=1)
        auditor_remote = True
    elif adapter_name == "anthropic-vertex":
        audit_llm = _build_adapter("anthropic-vertex", model=audit_model or config.ANTHROPIC_VERTEX_AUDIT_MODEL,
                                   temperature=0.0)
        auditor_remote = True
    else:
        audit_llm = None
        auditor_remote = True

    project_context = load_project_context(str(target))
    agent = SecurityAgent(adapter=llm, tool_registry=get_registry(), audit_adapter=audit_llm)
    analysis_text, token_usage = agent.run(
        scope, project_context=project_context, botpsy_evidence=evidence_block,
    )

    report = ReportGenerator().from_agent_output(agent_text=analysis_text, scope=scope)
    report_text = format_report_text(report)

    target_after = _git_porcelain(target)
    finished = datetime.now(timezone.utc)

    meta = {
        "started_utc": started.isoformat(),
        "finished_utc": finished.isoformat(),
        "elapsed_seconds": (finished - started).total_seconds(),
        "target": str(target),
        "botpsy": {"base_url": f"http://127.0.0.1:{PORT}", "model": MODEL_ID, "loopback_only": True},
        "auditor": {"adapter": adapter_name, "model": audit_model or None,
                    "remote_transmission": auditor_remote,
                    "note": "El auditor puede ser remoto; el ledger (con fragmentos de código) se le transmitió."},
        "tool_versions": _tool_versions(),
        "worker": {"status": worker_result.status, "reason": worker_result.reason,
                   "tool_calls": worker_result.tool_calls,
                   "elapsed_seconds": worker_result.elapsed_seconds,
                   "coverage_gaps": worker_result.coverage_gaps},
        "tokens": {"input": token_usage.input_tokens, "output": token_usage.output_tokens},
        "target_git_status_before": target_before,
        "target_git_status_after": target_after,
        "target_unchanged": target_before == target_after,
    }

    (output_dir / "botpsy-worker-ledger.json").write_text(
        json.dumps({"status": worker_result.status, "reason": worker_result.reason,
                    "summary": worker_result.summary, "tool_calls": worker_result.tool_calls,
                    "elapsed_seconds": worker_result.elapsed_seconds,
                    "coverage_gaps": worker_result.coverage_gaps,
                    "evidence": worker_result.evidence},
                   ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    (output_dir / "report.md").write_text(report_text, encoding="utf-8")
    (output_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    return meta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="Directorio autorizado a auditar (read-only)")
    parser.add_argument("--output", required=True, help="Directorio externo donde escribir los artefactos")
    parser.add_argument("--adapter", default="gemini", help="Adaptador del auditor fuerte (default: gemini)")
    parser.add_argument("--model", default=None)
    parser.add_argument("--audit-model", default=None)
    args = parser.parse_args()

    target = Path(args.target).resolve()
    output_dir = Path(args.output).resolve()
    if output_dir == target or target in output_dir.parents:
        raise SystemExit("--output no puede estar dentro del target; los artefactos van fuera de él.")

    if not LLAMA_SERVER.is_file() or not GGUF.is_file():
        raise FileNotFoundError("No encuentro llama-server o BotPsy GGUF. Configura BOTPSY_LLAMA_SERVER y BOTPSY_GGUF.")
    os.environ["PATH"] = f"{VENV_BIN}{os.pathsep}{os.environ.get('PATH', '')}"

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = output_dir / f"llama-server-{stamp}.log"

    command = [
        str(LLAMA_SERVER), "--model", str(GGUF), "--host", "127.0.0.1", "--port", str(PORT),
        "--ctx-size", "4096", "--threads", "4", "--threads-batch", "4",
        "--batch-size", "512", "--ubatch-size", "128", "--temp", "0", "--n-predict", "256",
        "--no-webui", "--jinja", "--reasoning", "off", "--no-cache-prompt", "--parallel", "1",
    ]
    output_dir.mkdir(parents=True, exist_ok=True)
    meta = None
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 600
            while True:
                if process.poll() is not None:
                    raise RuntimeError(f"llama-server terminó al iniciar; revisa {log_path}")
                try:
                    import urllib.request
                    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=2) as resp:
                        if resp.status == 200:
                            break
                except Exception:
                    time.sleep(1)
                if time.monotonic() > deadline:
                    raise TimeoutError("BotPsy llama-server no quedó listo en 600 segundos")
            meta = run_trial(target, output_dir, adapter_name=args.adapter,
                             model=args.model, audit_model=args.audit_model)
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
    if meta is None:
        return 1
    meta["llama_server_log"] = str(log_path)
    (output_dir / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"worker_status": meta["worker"]["status"],
                      "report": str(output_dir / "report.md"),
                      "meta": str(output_dir / "meta.json"),
                      "target_unchanged": meta["target_unchanged"]},
                     ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
