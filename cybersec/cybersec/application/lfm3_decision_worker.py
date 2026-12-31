"""
LFM3DecisionWorker — router acotado de herramientas para el modo Compose.

Traduce una petición de evidencia del supervisor (request_evidence) en una
llamada estructurada sobre una allowlist cerrada de schemas reales, o devuelve
una abstención explícita (no_tool) / error (invalid_response, escalation_required).
Nunca ejecuta herramientas ni produce hallazgos.
"""

from dataclasses import dataclass, field
from typing import Literal, Optional
from urllib.parse import urlparse

from cybersec.domain.entities import ScanScope
from cybersec.infrastructure.adapters.openai_compat import OpenAICompatAdapter
from cybersec.infrastructure.tools.registry import TOOL_SCHEMAS, get_tool
from cybersec import config

import time
import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Allowlist exacta de follow-up LFM3 (MVP Compose)
# ---------------------------------------------------------------------------
ROUTER_ALLOWLIST: frozenset[str] = frozenset({
    "list_code_files",
    "read_code_snippet",
    "lookup_dependency_advisories",
    "lookup_manifest_advisories",
})

# Parámetro de ruta, obligatorio y confinado, de cada herramienta que lee archivos
PATH_PARAMS = {
    "list_code_files": "directory",
    "read_code_snippet": "file_path",
    "lookup_manifest_advisories": "manifest_path",
}

# Schemas reales filtrados a la allowlist
ROUTER_SCHEMAS: list[dict] = [
    s for s in TOOL_SCHEMAS if s["name"] in ROUTER_ALLOWLIST
]

# System prompt del router: acotado, sin margen para inventar tools
ROUTER_SYSTEM_PROMPT = """Eres un router de herramientas acotado para un agente de ciberseguridad.
Recibes una petición de evidencia (request + reason) y un resumen de evidencia previa.
Debes decidir si necesitas ejecutar UNA herramienta de la allowlist o abstenerte.

Allowlist de herramientas permitidas:
- list_code_files(directory): lista archivos de código en un directorio
- read_code_snippet(file_path): lee un archivo de código fuente
- lookup_dependency_advisories(package, ecosystem, version): consulta OSV.dev para un paquete
- lookup_manifest_advisories(manifest_path): consulta OSV.dev para un manifiesto requirements.txt

Reglas:
1. Si la petición requiere evidencia que una de estas 4 herramientas puede aportar,
   emite EXACTAMENTE una llamada estructurada a la herramienta adecuada con sus args.
2. Si ninguna herramienta autorizada puede aportar lo solicitado, responde en texto
   sin tool calls (abstención: no_tool). No inventes herramientas.
3. No llames a scan_code_security, check_dependencies, scan_ports, analyze_logs,
   check_configs ni note_context: no están en la allowlist de este modo.
4. No clasifiques findings, no redactes informes, no declares seguro el target.
5. Si la respuesta se truncaría (finish_reason=length), no intentes interpretar
   texto parcial como una tool call.
6. Si el resumen de evidencia previa ya cubre lo pedido, abstente: no repitas la tool.
7. Si la petición pide una ruta fuera de Scope code_directory, una ruta relativa,
   un path con '..' o una herramienta que no está en la allowlist, abstente.
8. Cuando llames una tool de ruta, copia la ruta absoluta dentro del scope.
   No inventes rutas ni dejes argumentos vacíos.

Responde únicamente con la llamada de función o con texto de abstención.
"""


# ---------------------------------------------------------------------------
# DTOs
# ---------------------------------------------------------------------------

@dataclass
class EvidenceRequest:
    request: str
    reason: str
    evidence_summary: str


@dataclass
class RouteResult:
    status: Literal["tool_call", "no_tool", "invalid_response", "escalation_required", "failed"]
    tool_name: Optional[str] = None
    arguments: dict = field(default_factory=dict)
    reason: str = ""
    provider_metadata: dict = field(default_factory=dict)
    latency_seconds: float = 0.0


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------

class LFM3DecisionWorker:
    def __init__(
        self,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        max_tokens: Optional[int] = None,
    ):
        self._base_url = base_url or config.LFM3_BASE_URL
        self._model = model or config.LFM3_MODEL
        self._max_tokens = max_tokens if max_tokens is not None else config.LFM3_MAX_TOKENS

    def _build_adapter(self) -> OpenAICompatAdapter:
        return OpenAICompatAdapter(
            base_url=self._base_url,
            model=self._model,
            tool_call_max_tokens=self._max_tokens,
            temperature=0,
            request_timeout=600,
        )

    def _resolved_within_scope(self, path: str, scope: ScanScope) -> tuple[bool, str]:
        """True si path, ya resuelto (symlinks y ..), queda dentro del scope."""
        if not scope.code_directory:
            return False, "sin code_directory"
        try:
            base = Path(scope.code_directory).resolve()
            target = Path(path).resolve()
        except OSError:
            return False, f"no se pudo resolver la ruta: {path}"
        if target == base or base in target.parents:
            return True, ""
        return False, f"ruta fuera del scope tras resolver symlinks: {path} (scope: {scope.code_directory})"

    def _annotate_metadata(self, meta: dict) -> dict:
        meta = dict(meta or {})
        request = meta.get("request") if isinstance(meta.get("request"), dict) else {}
        if not meta.get("tool_schema_sha256"):
            meta["tool_schema_sha256"] = request.get("tool_schema_sha256")
        meta["model"] = meta.get("served_model") or meta.get("requested_model") or self._model
        meta["runtime"] = os.getenv("LFM3_RUNTIME", "unspecified")
        return meta

    def _validate_tool_args(self, tool_name: str, args: dict, scope: ScanScope) -> tuple[bool, str]:
        """Valida que los args de la tool sean permitidos y estén en scope."""
        # Rechazar args extra fuera de schema (defensa en profundidad)
        allowed_params = {
            "list_code_files": {"directory", "code_directory"},
            "read_code_snippet": {"file_path", "code_directory"},
            "lookup_dependency_advisories": {"package", "ecosystem", "version"},
            "lookup_manifest_advisories": {"manifest_path", "code_directory"},
        }.get(tool_name, set())

        for key in args:
            if key not in allowed_params:
                return False, f"argumento '{key}' no permitido para {tool_name}"

        # Override de code_directory con el scope real (confinamiento)
        if scope.code_directory and "code_directory" in allowed_params:
            args["code_directory"] = scope.code_directory

        # Sin alcance o sin ruta, la herramienta usaría el directorio de trabajo del proceso.
        path_param = PATH_PARAMS.get(tool_name)
        if path_param:
            path = args.get(path_param)
            if not scope.code_directory:
                return False, f"{tool_name} requiere un code_directory en el alcance"
            if not isinstance(path, str) or not os.path.isabs(path):
                return False, f"{path_param} debe ser una ruta absoluta: {path}"
            inside, why = self._resolved_within_scope(path, scope)
            if not inside:
                return False, f"{path_param} fuera del scope: {path} ({why})"

        return True, ""

    def route(self, request: EvidenceRequest, scope: ScanScope) -> RouteResult:
        """Ruta una petición de evidencia a una herramienta o abstención."""
        started = time.perf_counter()

        try:
            adapter = self._build_adapter()

            # Construir mensajes
            user_content = (
                f"Petición de evidencia: {request.request}\n"
                f"Motivo: {request.reason}\n"
                f"Evidencia previa: {request.evidence_summary}\n"
                f"Scope code_directory: {scope.code_directory or 'ninguno'}"
            )

            messages = [
                {"role": "system", "content": ROUTER_SYSTEM_PROMPT},
                {"role": "user", "content": user_content},
            ]

            response = adapter.chat(
                messages=[__import__("cybersec.domain.llm_adapter", fromlist=["Message"]).Message(**m) for m in messages],
                tools=ROUTER_SCHEMAS,
            )

            latency = round(time.perf_counter() - started, 3)
            meta = self._annotate_metadata(response.provider_metadata)
            meta["latency_seconds"] = latency
            finish_reason = meta.get("finish_reason")
            response_kind = meta.get("response_kind", "unknown")

            # Caso 1: LLM emitió tool call(s)
            if response.tool_calls:
                # Si se truncó, no confiar en tool call parcial
                if finish_reason == "length":
                    return RouteResult(
                        status="invalid_response",
                        reason="finish_reason=length: respuesta truncada, tool call incompleto",
                        provider_metadata=meta,
                        latency_seconds=latency,
                    )

                # Solo aceptamos una tool call
                if len(response.tool_calls) > 1:
                    return RouteResult(
                        status="escalation_required",
                        reason="más de una herramienta solicitada: ambigua",
                        provider_metadata=meta,
                        latency_seconds=latency,
                    )

                tc = response.tool_calls[0]
                tool_name = tc["name"]
                args = dict(tc.get("args", {}))

                # Validar allowlist
                if tool_name not in ROUTER_ALLOWLIST:
                    return RouteResult(
                        status="invalid_response",
                        reason=f"herramienta '{tool_name}' fuera de la allowlist de router",
                        provider_metadata=meta,
                        latency_seconds=latency,
                    )

                # Validar args y scope
                ok, reason = self._validate_tool_args(tool_name, args, scope)
                if not ok:
                    return RouteResult(
                        status="invalid_response",
                        reason=reason,
                        provider_metadata=meta,
                        latency_seconds=latency,
                    )

                return RouteResult(
                    status="tool_call",
                    tool_name=tool_name,
                    arguments=args,
                    reason="",
                    provider_metadata=meta,
                    latency_seconds=latency,
                )

            # Caso 2: Texto sin tool call (abstención o truncamiento)
            if finish_reason == "length":
                return RouteResult(
                    status="invalid_response",
                    reason="finish_reason=length: respuesta truncada sin tool call",
                    provider_metadata=meta,
                    latency_seconds=latency,
                )

            if not (response.content or "").strip():
                return RouteResult(
                    status="invalid_response",
                    reason="respuesta vacía: no es una abstención",
                    provider_metadata=meta,
                    latency_seconds=latency,
                )

            # Texto no vacío y sin tool calls → abstención explícita.
            return RouteResult(
                status="no_tool",
                reason=response.content or "sin herramienta aplicable",
                provider_metadata=meta,
                latency_seconds=latency,
            )

        except Exception as exc:
            latency = round(time.perf_counter() - started, 3)
            return RouteResult(
                status="failed",
                reason=f"error del worker: {type(exc).__name__}",
                provider_metadata={"error": str(exc), "latency_seconds": latency},
                latency_seconds=latency,
            )
