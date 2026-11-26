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
import posixpath

# ---------------------------------------------------------------------------
# Allowlist exacta de follow-up LFM3 (MVP Compose)
# ---------------------------------------------------------------------------
ROUTER_ALLOWLIST: frozenset[str] = frozenset({
    "list_code_files",
    "read_code_snippet",
    "lookup_dependency_advisories",
    "lookup_manifest_advisories",
})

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
        )

    def _is_path_in_scope(self, path: str, scope: ScanScope) -> bool:
        """Devuelve True si path absoluto está dentro de scope.code_directory."""
        if not scope.code_directory:
            return False
        # Normalizar y resolver ..
        code_dir = os.path.normpath(scope.code_directory)
        target = os.path.normpath(path)
        # Debe empezar por el code_directory
        return target == code_dir or target.startswith(code_dir + os.sep)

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

        # Validar paths contra scope
        if tool_name == "read_code_snippet" and "file_path" in args:
            fp = args["file_path"]
            if not os.path.isabs(fp):
                return False, f"file_path debe ser absoluto: {fp}"
            if not self._is_path_in_scope(fp, scope):
                return False, f"file_path fuera del scope: {fp} (scope: {scope.code_directory})"
            # Rechazar path traversal
            if ".." in posixpath.normpath(fp):
                return False, f"path traversal detectado: {fp}"

        if tool_name == "list_code_files" and "directory" in args:
            dp = args["directory"]
            if not os.path.isabs(dp):
                return False, f"directory debe ser absoluta: {dp}"
            if not self._is_path_in_scope(dp, scope):
                return False, f"directory fuera del scope: {dp} (scope: {scope.code_directory})"

        if tool_name == "lookup_manifest_advisories" and "manifest_path" in args:
            mp = args["manifest_path"]
            if not os.path.isabs(mp):
                return False, f"manifest_path debe ser absoluto: {mp}"
            if not self._is_path_in_scope(mp, scope):
                return False, f"manifest_path fuera del scope: {mp}"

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
            meta = dict(response.provider_metadata or {})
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

            # finish_reason == "stop" y sin tool calls → no_tool explícito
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
