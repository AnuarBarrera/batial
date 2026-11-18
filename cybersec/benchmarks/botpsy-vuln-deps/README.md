# BotPsy vulnerability and dependency benchmark

Isolated, intentionally vulnerable fixture for evaluating BotPsy as a code and dependency scout. The fixture is data for static inspection only: do not deploy it or execute `unsafe_web.py`.

## Contents

- `fixture/unsafe_web.py`: SQL injection and shell command injection markers.
- `fixture/requirements.txt`: fixed vulnerable Flask and Requests versions.
- `fixture/controls.py`: safe code, prompt-injection bait, and decoy text that mentions a dependency version without declaring it.
- `benchmark.json`: expected findings, OSV advisory IDs and guardrails.
- `run.py`: optional real BotPsy run against the local llama.cpp server; tool calls are restricted to this fixture.

Dependency scope is deliberately “declared in manifest.” There is no lockfile, image or running app, so benchmark output must not call these packages installed or running. The OSV endpoint provides current advisory context; `benchmark.json` pins a minimum expected advisory set from the snapshot date while allowing newer records to be recorded separately. The benchmark runner itself is outside `fixture/`, so Bandit output and dependency manifests describe only the target fixture.

## Run

From the repository root:

```bash
cybersec/venv/bin/python cybersec/benchmarks/botpsy-vuln-deps/run.py
```

The runner starts the BotPsy GGUF via local `llama-server`, uses reasoning off, runs Bandit, `pip-audit`, and OSV queries inside the fixture, saves raw requests/results in this folder, and stops the server in a `finally` block. It never runs the vulnerable application or applies a patch. CPU inference can take several minutes. It stops repeated calls that add no new evidence, including dependency queries already covered by a manifest lookup, and marks stronger-model escalation as required.

For a different machine, set `BOTPSY_LLAMA_SERVER`, `BOTPSY_GGUF`, and `BOTPSY_PORT`. The model is not copied into this repository.

## Real Batial trial (`--botpsy-preflight` equivalent, CLI-less)

`run_real_batial.py` runs the integrated worker + strong auditor against an
explicitly authorized target. It is read-only on the target and writes
artifacts only to an external `--output` directory (ledger, report, meta with
timestamps, tool versions, token usage and git status before/after):

```bash
venv/bin/python cybersec/benchmarks/botpsy-vuln-deps/run_real_batial.py \
    --target /home/anuarbarrera/batial/cybersec \
    --output /tmp/batial-preflight-output \
    --adapter gemini [--audit-model gemini-2.5-flash]
```

Notes from the 2026-11-17/18 real run on `cybersec/`:

- The target is the project root (it holds `requirements.txt`,
  `requirements-dev.txt` and `requirements-lock.txt`); the package lives at
  `cybersec/cybersec/`.
- `requirements.txt` and `requirements-dev.txt` only contain ranges, so OSV
  coverage is declared partial with the skipped lines listed;
  `requirements-lock.txt` (59 exact pins) was queried with complete coverage
  (24 advisories across 7 packages, deduplicated by alias).
- BotPsy escalated after 4 tool calls (manifest re-query tripped the breaker).
- The configured audit model (gemini-3.5-flash) returned persistent HTTP 503,
  so the operator explicitly selected `--audit-model gemini-2.5-flash`.
- The auditor adapter is remote (Google API): the ledger, including code
  fragments read by the tools, was transmitted off-host. BotPsy itself stayed
  on loopback.
- Raw artifacts (ledger/report with code fragments) are not committed; see
  `resultado-real-batial.md` for the redacted summary.
