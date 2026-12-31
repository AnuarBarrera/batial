import fcntl
import hashlib
import os
from collections import Counter
from contextlib import contextmanager, nullcontext
from datetime import datetime
from pathlib import Path

import click
from cybersec import config
from cybersec.domain.entities import ScanScope
from cybersec.domain.llm_adapter import TokenUsage
from cybersec.infrastructure.preconditions import check_preconditions
from cybersec.infrastructure.tools.registry import get_registry
from cybersec.infrastructure.tracing import RunTracer
from cybersec.application.agent import SecurityAgent
from cybersec.application.context_loader import (
    EXCEPTIONS_FILENAME, load_project_context, load_exceptions, read_exceptions, write_context_notes, format_context_notes,
)
from cybersec.application.lfm3_decision_worker import LFM3DecisionWorker
from cybersec.application.report import ReportGenerator, format_report_text
from cybersec.application.review import MANUAL_SOURCES, SEVERITIES, ReviewEngine, ReviewState
from cybersec.infrastructure.local_ranker import LocalRanker
from cybersec.application.patcher import PatchProposer, write_patch_files
from cybersec.application.patch_verifier import PatchVerifier
from cybersec.infrastructure.adapters.rate_limit import RateLimitedAdapter, RateLimiter
from cybersec.infrastructure.container import ContainerRunner, SandboxUnavailable


_COST_PER_1M = {
    "meta/muse-ember-1.1":   {"input": 0.07,   "output": 0.35},
    "openai/gpt-6-luna":     {"input": 0.10,   "output": 0.50},
    "gemini-4-neon":         {"input": 3.00,   "output": 15.00},
    "gemini-2.5-flash":      {"input": 0.075,  "output": 0.30},
    "gemini-2.5-pro":        {"input": 1.25,   "output": 10.00},
    "claude-haiku-4-5":      {"input": 0.80,   "output": 4.00},
    "claude-sonnet-4-5":     {"input": 3.00,   "output": 15.00},
    "claude-sonnet-4-6":     {"input": 3.00,   "output": 15.00},
    "claude-opus-4-8":       {"input": 15.00,  "output": 75.00},
}


def _cost(model: str, usage: TokenUsage) -> float | None:
    """USD a precio estándar; el razonamiento se cobra como salida."""
    prices = _COST_PER_1M.get(model)
    if not prices:
        return None
    return (usage.input_tokens * prices["input"]
            + (usage.output_tokens + usage.thinking_tokens) * prices["output"]) / 1_000_000


def _print_token_summary(usage, adapter: str, model: str | None) -> None:
    if not usage or usage.total == 0:
        return
    effective_model = model or {"vertex": config.GEMINI_VERTEX_MODEL, "gemini": config.GEMINI_MODEL,
                                 "anthropic-vertex": "claude-sonnet-4-5", "openai": config.OPENAI_COMPAT_MODEL}.get(adapter, "")
    click.echo("\n" + "─" * 60)
    click.echo(f"Tokens utilizados: {usage.input_tokens:,} entrada / {usage.output_tokens:,} salida / "
               f"{usage.thinking_tokens:,} razonamiento (total: {usage.total:,})")
    prices = _COST_PER_1M.get(effective_model)
    if prices:
        cost = _cost(effective_model, usage)
        click.echo(f"Costo estimado ({effective_model}): ${cost:.4f} USD")
    else:
        comparisons = []
        for m in _COST_PER_1M:
            c = _cost(m, usage)
            comparisons.append(f"{m}: ${c:.4f}")
        click.echo("Costo estimado por modelo:")
        for line in comparisons:
            click.echo(f"  {line}")
    click.echo("─" * 60)


def _build_adapter(adapter_name: str, model: str = None, temperature: float = None, location: str = None,
                    top_p: float = None, top_k: int = None, **gemini_options):
    project = {"vertex": config.GOOGLE_CLOUD_PROJECT, "anthropic-vertex": config.ANTHROPIC_VERTEX_PROJECT}
    if not project.get(adapter_name, "no aplica"):
        raise click.UsageError("Indica tu proyecto de Google Cloud en .env: GOOGLE_CLOUD_PROJECT=tu-proyecto")
    if adapter_name == "anthropic-vertex":
        from cybersec.infrastructure.adapters.anthropic_vertex import AnthropicVertexAdapter
        return AnthropicVertexAdapter(
            model=model or config.ANTHROPIC_VERTEX_MODEL,
            project=config.ANTHROPIC_VERTEX_PROJECT,
            region=location or config.ANTHROPIC_VERTEX_REGION,
            temperature=temperature,
        )
    elif adapter_name == "vertex":
        from cybersec.infrastructure.adapters.gemini import GeminiAdapter
        return GeminiAdapter(
            model=model or config.GEMINI_VERTEX_MODEL,
            temperature=temperature,
            project=config.GOOGLE_CLOUD_PROJECT,
            location=location or config.GOOGLE_CLOUD_LOCATION,
            top_p=top_p,
            top_k=top_k,
            **gemini_options,
        )
    elif adapter_name == "gemini":
        from cybersec.infrastructure.adapters.gemini import GeminiAdapter
        if not config.GEMINI_API_KEY:
            raise click.UsageError("GEMINI_API_KEY no configurada en .env")
        return GeminiAdapter(api_key=config.GEMINI_API_KEY, model=model or config.GEMINI_MODEL, temperature=temperature,
                              top_p=top_p, top_k=top_k, **gemini_options)
    else:
        from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter
        if not config.OPENAI_COMPAT_BASE_URL:
            raise click.UsageError("OPENAI_COMPAT_BASE_URL no configurada en .env")
        try:
            return OpenAICompatAdapter(base_url=config.OPENAI_COMPAT_BASE_URL,
                                       model=model or config.OPENAI_COMPAT_MODEL,
                                       api_key=config.OPENAI_COMPAT_API_KEY)
        except ValueError as exc:
            raise click.UsageError(f"OPENAI_COMPAT_BASE_URL: {exc}") from exc


@click.group()
def cli():
    """Agente de ciberseguridad — diagnóstico local con IA."""


@cli.command()
@click.option("--host", default="localhost", show_default=True, help="Host a analizar")
@click.option("--log", "logs", multiple=True, help="Archivo de log (repetible). Ej: --log /var/log/auth.log")
@click.option("--code-dir", default=None, help="Directorio de código a analizar")
@click.option("--type", "types", multiple=True,
              type=click.Choice(["network", "logs", "deps", "code", "config"]),
              help="Tipo de análisis (repetible). Default: todos (code solo con --code-dir).")
@click.option("--email", default=None, help="Email para recibir el reporte")
@click.option("--adapter", default="gemini",
              type=click.Choice(["gemini", "openai", "vertex", "anthropic-vertex"]),
              show_default=True, help="Adaptador LLM a usar")
@click.option("--model", default=None,
              help="Modelo a usar (override del configurado por defecto, ej: claude-opus-4-8, gemini-2.5-pro)")
@click.option("--audit-model", default=None,
              help="Modelo para el paso de auditoría (override). Default: mismo adaptador con modelo de config)")
@click.option("--location", default=None,
              help="Región de Vertex AI (ej: us-central1, global). Override de GOOGLE_CLOUD_LOCATION / ANTHROPIC_VERTEX_REGION)")
@click.option("--trace-dir", default=None,
              help="Directorio para el trace JSONL: modelo, schemas, finish_reason, tool calls, latencia y uso de tokens. "
                   "El trace puede incluir argumentos y fragmentos de respuestas.")
@click.option("--max-iterations", default=None, type=int,
              help="Límite de iteraciones del agente (default: 15). Sube para análisis más exhaustivos.")
@click.option("--max-rpm", default=None, type=click.IntRange(min=1),
              help="Peticiones por minuto que permite tu plan; si hace falta, espera entre llamadas.")
@click.option("--max-tpm", default=None, type=click.IntRange(min=1),
              help="Tokens de entrada por minuto que permite tu plan. Ej. plan gratuito: 250000.")
@click.option("--lfm3-worker", is_flag=True, default=False,
              help="Activa el router LFM3 (modo Compose). Requiere el servicio lfm3 saludable.")
@click.option("--verbose", is_flag=True, default=False,
              help="Muestra herramientas llamadas en cada iteración en lugar de la barra de progreso.")
@click.option("--exceptions-file", default=None,
              help="Archivo .md con hallazgos aceptados. El .cybersec-exceptions.md de --code-dir "
                   "no se usa solo: indícalo aquí si confías en él.")
@click.option("--propose-patches", is_flag=True, default=False,
              help="Genera propuestas de parche (Fase 2a) para hallazgos remediables "
                   "con archivo identificado. Requiere --code-dir.")
@click.option("--patch-dir", default=None,
              help="Directorio donde guardar los .patch generados. "
                   "Debe estar fuera del proyecto. Default: ~/.local/state/batial/patches/.")
@click.option("--validate-patches", is_flag=True, default=False,
              help="Prueba cada parche en un contenedor sin red y vuelve a escanear (Fase 2b). No aplica nada. "
                   "Requiere --propose-patches, --sandbox-image y --test-cmd.")
@click.option("--sandbox-image", default=None,
              help="Imagen Docker local con las dependencias del proyecto ya instaladas.")
@click.option("--test-cmd", default=None, help='Comando de pruebas. Ej: "python -m pytest -q"')
@click.option("--test-timeout", default=600, show_default=True, type=click.IntRange(min=1),
              help="Segundos máximos por cada ejecución de las pruebas.")
def scan(host, logs, code_dir, types, email, adapter, model, audit_model, location,
         trace_dir, max_iterations, verbose, lfm3_worker, exceptions_file, propose_patches, patch_dir,
         validate_patches, sandbox_image, test_cmd, test_timeout, max_rpm, max_tpm):
    """Ejecuta un análisis de seguridad en el sistema."""
    warnings = check_preconditions()
    for warning in warnings:
        click.echo(click.style(f"⚠️  {warning}", fg="yellow"))
    if warnings:
        click.echo()

    if propose_patches and not code_dir:
        raise click.UsageError("--propose-patches requiere --code-dir")
    if propose_patches:
        patch_dir = patch_dir or str(_state_base() / "patches" / _project_id(code_dir))
        if Path(patch_dir).resolve().is_relative_to(Path(code_dir).resolve()):
            # Un parche puede llevar el secreto que elimina; dentro del repo acabaría en git.
            raise click.UsageError("--patch-dir debe estar fuera del proyecto analizado")
    sandbox = None
    if validate_patches:
        for option, value in (("--propose-patches", propose_patches), ("--sandbox-image", sandbox_image),
                              ("--test-cmd", test_cmd)):
            if not value:
                raise click.UsageError(f"--validate-patches requiere {option}")
        try:
            sandbox = ContainerRunner(sandbox_image, test_cmd, timeout=test_timeout)
            sandbox.check()
        except (SandboxUnavailable, ValueError) as exc:
            raise click.ClickException(str(exc)) from exc

    scope = ScanScope(
        target_host=host,
        log_files=list(logs),
        code_directory=code_dir,
        analysis_types=list(types) or ["network", "logs", "deps", "config", *(["code"] if code_dir else [])],
        email_report_to=email,
    )

    click.echo(f"\nIniciando análisis de seguridad en {host}...")
    click.echo(f"   Análisis: {', '.join(scope.analysis_types)}")
    if logs:
        click.echo(f"   Logs: {', '.join(logs)}")
    click.echo()

    # temperature=0.0 + top_k=1: confirmado empíricamente (ver analisis.txt) que
    # estabiliza el primer batch de tool calls y reduce la varianza de hallazgos
    # entre corridas frente al muestreo por defecto del modelo.
    llm = _build_adapter(adapter, model=model, location=location, temperature=0.0, top_k=1)

    # --- Modo LFM3 worker: crear router y pasar a SecurityAgent ---
    tool_router = None
    if lfm3_worker:
        tool_router = LFM3DecisionWorker()
        click.echo("Modo LFM3 worker activado: router acotado de herramientas.")
    if adapter == "gemini":
        audit_llm = _build_adapter("gemini", model=audit_model or config.GEMINI_AUDIT_MODEL, temperature=0.0, top_k=1)
    elif adapter == "vertex":
        audit_llm = _build_adapter("vertex", model=audit_model or config.GEMINI_VERTEX_AUDIT_MODEL, temperature=0.0, location=location, top_k=1)
    elif adapter == "anthropic-vertex":
        audit_llm = _build_adapter("anthropic-vertex", model=audit_model or config.ANTHROPIC_VERTEX_AUDIT_MODEL, temperature=0.0, location=location)
    else:
        audit_llm = _build_adapter("openai", model=audit_model) if audit_model else None
    if max_rpm or max_tpm:
        limiter = RateLimiter(max_rpm, max_tpm, on_wait=lambda message: click.echo(f"\n  {message}"))
        llm = RateLimitedAdapter(llm, limiter)
        audit_llm = RateLimitedAdapter(audit_llm, limiter) if audit_llm else None
    registry = get_registry()

    trace_cm = nullcontext()
    if trace_dir:
        Path(trace_dir).mkdir(parents=True, exist_ok=True)
        trace_path = Path(trace_dir) / f"run-{datetime.now().strftime('%Y%m%dT%H%M%S%f')}.jsonl"
        trace_cm = RunTracer(trace_path)
        click.echo(f"Trace de diagnóstico: {trace_path}")

    project_context = load_project_context(code_dir)
    accepted = load_exceptions(exceptions_file)
    repo_exceptions = Path(code_dir) / EXCEPTIONS_FILENAME if code_dir else None
    if repo_exceptions and repo_exceptions.exists() and not exceptions_file:
        click.echo(click.style(f"⚠️  Se ignoró {repo_exceptions}. Si confías en él, usa "
                               f"--exceptions-file {repo_exceptions}", fg="yellow"))

    with trace_cm as tracer:
        effective_max = max_iterations or 15
        agent = SecurityAgent(
            adapter=llm, tool_registry=registry, audit_adapter=audit_llm, tracer=tracer,
            tool_router=tool_router,
            **({"max_iterations": max_iterations} if max_iterations is not None else {}),
        )

        if verbose:
            def _on_iteration(num: int, tool_calls: list) -> None:
                if not tool_calls:
                    click.echo(f"[{num}/{effective_max}] → sin herramientas — generando reporte")
                    return
                parts = []
                for tc in tool_calls:
                    args = tc.get("args", {})
                    first_val = next(iter(args.values()), None) if args else None
                    if first_val and isinstance(first_val, str):
                        label = f"{tc['name']}({first_val.split('/')[-1]})"
                    else:
                        label = tc["name"]
                    parts.append(label)
                click.echo(f"[{num}/{effective_max}] {', '.join(parts)}")

            analysis_text, token_usage = agent.run(
                scope,
                on_progress=lambda step: click.echo(f"  {step}") if "Auditando" in step else None,
                on_iteration=_on_iteration,
                project_context=project_context,
                accepted_findings=accepted,
            )
        else:
            total_steps = effective_max + 1
            with click.progressbar(length=total_steps, label="Analizando sistema",
                                    item_show_func=lambda step: step or "", show_eta=False) as bar:
                analysis_text, token_usage = agent.run(
                    scope,
                    on_progress=lambda step: bar.update(1, current_item=step),
                    project_context=project_context,
                    accepted_findings=accepted,
                )
                bar.update(max(0, bar.length - bar.pos), current_item="Completado")

    report = ReportGenerator().from_agent_output(agent_text=analysis_text, scope=scope,
                                                 exceptions=read_exceptions(exceptions_file))

    context_notes_path = write_context_notes(code_dir, agent.context_notes)
    if context_notes_path:
        click.echo(f"Contexto detectado: {context_notes_path}")

    patch_paths = {}
    if propose_patches:
        patch_adapter = audit_llm or llm
        context_notes_text = format_context_notes(agent.context_notes)
        # El análisis ya está pagado: se muestra antes de empezar con los parches.
        click.echo("\n" + format_report_text(report))
        proposer = PatchProposer(
            patch_adapter, registry, on_progress=lambda step: click.echo(f"  {step}"),
            on_patch=lambda finding: write_patch_files([finding], patch_dir),
        )
        proposer.propose_all(report.findings, code_dir, context_notes=context_notes_text)
        token_usage = (token_usage + proposer.usage) if token_usage else proposer.usage
        if sandbox:
            PatchVerifier(code_dir, sandbox, on_progress=lambda step: click.echo(f"  {step}")).verify_all(report.findings)
        patch_paths = write_patch_files(report.findings, patch_dir)

    report_text = format_report_text(report, patch_paths=patch_paths)
    click.echo("\n" + report_text)

    _print_token_summary(token_usage, adapter, model)

    if email:
        from cybersec.infrastructure.notifiers.email import MailgunNotifier
        notifier = MailgunNotifier(
            api_key=config.MAILGUN_API_KEY,
            domain=config.MAILGUN_DOMAIN,
            sender=config.MAILGUN_SENDER_EMAIL,
        )
        if notifier.send(to=email, subject=f"Reporte de Seguridad — {host}", body=report_text):
            click.echo(f"\nReporte enviado a {email}")
        else:
            click.echo(f"\nNo se pudo enviar el reporte a {email}")



# --- Revisión por fragmentos: línea base completa y después solo cambios ---

def _state_base() -> Path:
    if config.CYBERSEC_ARTIFACTS_DIR != "./artifacts":
        return Path(config.CYBERSEC_ARTIFACTS_DIR)
    return Path.home() / ".local/state/batial"


def _project_id(code_dir: str) -> str:
    root = Path(code_dir).resolve()
    return f"{root.name}-{hashlib.sha256(str(root).encode()).hexdigest()[:8]}"


def _review_state_path(code_dir: str, state_dir: str | None) -> Path:
    if state_dir:
        base = Path(state_dir)
    elif config.CYBERSEC_ARTIFACTS_DIR != "./artifacts":
        base = Path(config.CYBERSEC_ARTIFACTS_DIR) / "reviews"
    else:
        base = Path.home() / ".local/state/batial"
    return base / f"{_project_id(code_dir)}.json"


@contextmanager
def _review_engine(code_dir: str, state_dir: str | None, **kwargs):
    """Abre el estado con un candado: dos corridas a la vez perderían resultados."""
    path = _review_state_path(code_dir, state_dir)
    try:
        ReviewState.load(path, code_dir)  # valida la ubicación antes de crear nada
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            # Sin seguir enlaces ni vaciar: en una carpeta compartida otro podría haberlo preparado.
            fd = os.open(path.with_suffix(".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise click.ClickException(f"No se pudo abrir el candado de la revisión: {exc}")
        with os.fdopen(fd, "r+") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise click.ClickException("Ya hay una revisión de este repo en curso.")
            yield ReviewEngine(code_dir, ReviewState.load(path, code_dir), **kwargs)
    except ValueError as exc:
        raise click.ClickException(str(exc))


_REVIEW_SYSTEM = ("Eres un auditor de seguridad de código. Trabajas solo con el código que recibes y "
                  "respondes únicamente con el objeto JSON pedido.")


def _print_review_usage(r, model: str) -> None:
    """Separa lo enviado de lo recibido; el reparto código/instrucciones es estimado por caracteres."""
    def money(usage: TokenUsage) -> str:
        cost = _cost(model, usage)
        return "costo no disponible para este modelo" if cost is None else f"≈ ${cost:.4f} USD"

    u, h = r.usage, r.history
    code = round(u.input_tokens * r.code_chars / r.sent_chars)
    click.echo(f"\nTokens de esta corrida ({model}, {r.calls} llamadas)")
    click.echo(f"  Enviados: {u.input_tokens:,} (código ≈ {code:,}, instrucciones ≈ {u.input_tokens - code:,})")
    click.echo(f"  Recibidos: {u.output_tokens + u.thinking_tokens:,} "
               f"(respuesta {u.output_tokens:,}, razonamiento {u.thinking_tokens:,})")
    click.echo(f"  Total: {u.total:,}, {money(u)}")
    total = TokenUsage(h["input"], h["output"], h["thinking"])
    click.echo(f"  Acumulado de este repo: {total.total:,} ({total.input_tokens:,} enviados) en {h['calls']} llamadas")


def _origin(finding: dict) -> str:
    """De dónde salió: escáner, modelo (cuál) o quién lo registró."""
    return finding.get("model") or finding["source"]


def _fix_status(fix: dict) -> str:
    if "verdict" not in fix:
        return "sin verificar"
    label = {"not_fixed": "rechazada", "unsure": "sin conclusión", "fixed": "confirmada"}[fix["verdict"]]
    return f"{label} por {fix['verdict_by']}: {fix['verdict_reason']}"


_code_dir_option = click.option("--code-dir", required=True, type=click.Path(exists=True, file_okay=False),
                                help="Repo a revisar (solo lectura).")
_state_dir_option = click.option("--state-dir", default=None, help="Dónde guardar el avance, fuera del repo.")


@cli.command()
@_code_dir_option
@_state_dir_option
@click.option("--local-url", default=lambda: config.LOCAL_RANKER_URL or None,
              help="llama-server con d1-2B, p. ej. http://127.0.0.1:18099. Solo ordena la cola.")
@click.option("--local-minutes", type=float, default=None, help="Tiempo máximo para la prioridad local.")
@click.option("--deep", type=click.Choice(["gemini", "openai", "vertex", "anthropic-vertex"]), default=None,
              help="Modelo grande que analiza los fragmentos. Sin esta opción no se envía código a ningún modelo externo.")
@click.option("--model", default=None, help="Modelo para --deep. Con gemini: gemini-4-neon.")
@click.option("--location", default=None, help="Región de Vertex AI, p. ej. global.")
@click.option("--thinking", type=click.Choice(["low", "medium", "high"]), default=None,
              help="Razonamiento de Gemini. Por defecto: medium en Gemini 4; en otros, el del modelo.")
@click.option("--max-chunks", type=click.IntRange(min=1), default=40, show_default=True,
              help="Máximo de fragmentos por corrida para --deep.")
@click.option("--exclude", multiple=True, help="Ruta o patrón que no se revisa (se recuerda).")
@click.option("--full", is_flag=True, help="Vuelve a abrir la línea base y revisa todo.")
def review(code_dir, state_dir, local_url, local_minutes, deep, model, location, thinking, max_chunks, exclude, full):
    """Revisa el repo completo una vez y después solo lo que cambia."""
    adapter = None
    if deep:
        model = model or {"gemini": config.GEMINI_MODEL, "vertex": config.GEMINI_VERTEX_MODEL,
                          "anthropic-vertex": config.ANTHROPIC_VERTEX_MODEL}.get(deep, config.OPENAI_COMPAT_MODEL)
        options = {}
        if deep in ("gemini", "vertex"):
            if not thinking and model.startswith("gemini-4"):
                thinking = "medium"  # high costó más sin una mejora clara en nuestra medición
            options = {"system": _REVIEW_SYSTEM, "json_output": True, "thinking_level": thinking}
        elif thinking:
            raise click.UsageError("--thinking solo aplica a gemini y vertex.")
        adapter = _build_adapter(deep, model=model, location=location, temperature=0.0, top_k=1, **options)
        click.echo(f"Se enviarán hasta {max_chunks} fragmentos a {model}, con los secretos detectados ocultos, "
                   "más el código de las correcciones por verificar.")
    try:
        ranker = LocalRanker(local_url) if local_url else None
    except ValueError as exc:
        raise click.ClickException(str(exc))
    with _review_engine(code_dir, state_dir, ranker=ranker, deep=adapter, deep_name=model or "modelo",
                        on_progress=lambda m: click.echo(f"  {m}", err=True)) as engine:
        r = engine.run(max_chunks=max_chunks, full=full, exclude=exclude,
                       local_seconds=None if local_minutes is None else local_minutes * 60)

    click.echo(f"\nModo: {r.mode}")
    click.echo(f"Archivos: {r.total_files}. Fragmentos revisados a fondo: "
               f"{r.total_chunks - r.pending_chunks} de {r.total_chunks}.")
    if r.skipped:
        click.echo(f"Fuera de la revisión: {len(r.skipped)} rutas.")
        for reason, n in Counter(r.skipped.values()).most_common():
            click.echo(f"  {n} × {reason}")
    for path, reason in list(r.failed.items())[:20]:
        click.echo(f"  SIN REVISAR {path}: {reason}")
    if r.verified:
        click.echo(f"\nCorrecciones verificadas en esta corrida: {len(r.verified)}")
        for f in r.verified:
            fixer = f", corregido por {f['fix']['by']}" if f.get("fix") else ""
            click.echo(f"  {f['id']} {f['title']} (origen: {_origin(f)}{fixer}, verificado por {f['status_by']})")
    if r.open_findings:
        click.echo(f"\nHallazgos abiertos: {len(r.open_findings)}")
        for f in r.open_findings[:50]:
            click.echo(f"  {f['id']} [{f['severity']}] {f['path']}:{f['line']} {f['title']} (origen: {_origin(f)})")
            if f.get("fix"):
                click.echo(f"      corrección de {f['fix']['by']}, {_fix_status(f['fix'])}")
    if r.informative:
        click.echo(f"Avisos de severidad baja (no bloquean): {r.informative}")
    for item in r.needs_human[:20]:
        label = "EN DUDA, SE REINTENTA CON --deep" if item["retry"] else "NECESITA UNA PERSONA"
        click.echo(f"  {label} {item['path']}:{item['lines'][0]}-{item['lines'][1]}: {item['reason']}")
    if r.next_up:
        click.echo("Siguientes en la cola: " + ", ".join(r.next_up))
    for error in r.errors:
        click.echo(click.style(f"⚠️  {error}", fg="yellow"))
    if r.usage.total:
        _print_review_usage(r, model)
    if r.closed:
        click.echo("\nEstado: CERRADA. Todo revisado y sin hallazgos pendientes. No garantiza que no existan fallos.")
    else:
        click.echo("\nEstado: ABIERTA. Aún no se puede dar el repo por revisado.")
    click.echo("Las dependencias se revisan aparte: cybersec scan --type deps")


@cli.command("review-accept")
@_code_dir_option
@_state_dir_option
@click.argument("finding_id")
@click.option("--reason", required=True)
@click.option("--fixed", is_flag=True, help="Está corregido o era falso, en vez de aceptado como riesgo.")
def review_accept(code_dir, state_dir, finding_id, reason, fixed):
    """Una persona acepta o cierra un hallazgo, con motivo."""
    with _review_engine(code_dir, state_dir) as engine:
        engine.accept(finding_id, reason, fixed=fixed)
    click.echo(f"{finding_id}: {'cerrado' if fixed else 'aceptado'}")


@cli.command("review-add")
@_code_dir_option
@_state_dir_option
@click.argument("place", metavar="ARCHIVO:LÍNEA")
@click.option("--title", required=True)
@click.option("--severity", required=True, type=click.Choice(SEVERITIES))
@click.option("--source", required=True, type=click.Choice(MANUAL_SOURCES), help="Quién lo detectó.")
@click.option("--reason", required=True, help="Por qué es un problema.")
@click.option("--recommendation", default="")
@click.option("--cwe", default="")
def review_add(code_dir, state_dir, place, title, severity, source, reason, recommendation, cwe):
    """Registra un hallazgo que Batial no detectó, con su origen."""
    path, _, line = place.rpartition(":")
    if not line.isdigit():
        raise click.UsageError("Indica el lugar como archivo:línea.")
    with _review_engine(code_dir, state_dir) as engine:
        fid = engine.add_finding(path, int(line), title, severity, source, reason, recommendation, cwe)
    click.echo(f"{fid}: registrado (origen: {source})")


@cli.command("review-fix")
@_code_dir_option
@_state_dir_option
@click.argument("finding_id")
@click.option("--by", required=True, help="Quién hizo la corrección.")
@click.option("--note", required=True, help="En qué consiste.")
@click.option("--evidence", multiple=True, metavar="ARCHIVO:LÍNEA",
              help="Dónde está la corrección (repetible). Se envía al verificar junto con el lugar del hallazgo.")
def review_fix(code_dir, state_dir, finding_id, by, note, evidence):
    """Vincula una corrección con su hallazgo; se cierra cuando --deep la confirma."""
    with _review_engine(code_dir, state_dir) as engine:
        engine.declare_fix(finding_id, by, note, evidence)
    click.echo(f"{finding_id}: corrección de {by} registrada; falta verificarla con review --deep")


@cli.command("review-mark")
@_code_dir_option
@_state_dir_option
@click.argument("paths", nargs=-1)
@click.option("--all-pending", is_flag=True, help="Todos los archivos pendientes.")
@click.option("--reason", required=True)
def review_mark(code_dir, state_dir, paths, all_pending, reason):
    """Una persona da archivos por revisados, con motivo."""
    if bool(paths) == all_pending:
        raise click.UsageError("Indica rutas o --all-pending.")
    with _review_engine(code_dir, state_dir) as engine:
        n = engine.mark(engine.pending_paths() if all_pending else paths, reason)
    click.echo(f"Fragmentos marcados como revisados por una persona: {n}")
