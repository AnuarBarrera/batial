import hashlib
import json
import logging
import re
import time
from urllib.parse import urlsplit

import requests
from cybersec.domain.llm_adapter import LLMAdapter, Message, TokenUsage
from cybersec.infrastructure.local_ranker import _is_private

logger = logging.getLogger(__name__)

_SYSTEM = (
    "Eres un agente experto en ciberseguridad. Usa las herramientas disponibles para "
    "recopilar información del sistema y genera un diagnóstico con hallazgos, "
    "severidad y recomendaciones concretas. Cuando una herramienta registrada sea "
    "necesaria, emite una llamada de función estructurada que respete su schema; no "
    "te limites a explicar en prosa cuál herramienta debería ejecutarse. Responde en "
    "texto cuando ninguna herramienta sea necesaria. No afirmes que una herramienta "
    "se ejecutó hasta recibir su resultado."
)


def _to_openai_tool(spec: dict) -> dict:
    props = {
        name: {"type": info.get("type", "string"), "description": info.get("description", "")}
        for name, info in spec.get("parameters", {}).items()
    }
    required = [n for n, i in spec.get("parameters", {}).items() if i.get("required")]
    return {
        "type": "function",
        "function": {
            "name": spec["name"],
            "description": spec["description"],
            "parameters": {"type": "object", "properties": props, "required": required},
        },
    }


def _sha256_json(value) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _request_metadata(model: str, messages: list[dict], tools: list[dict]) -> dict:
    message_shapes = []
    for message in messages:
        shape = {"role": message.get("role", "unknown")}
        content = message.get("content")
        if isinstance(content, str):
            shape["content_chars"] = len(content)
        if message.get("tool_calls"):
            shape["assistant_tool_names"] = [
                call.get("function", {}).get("name", "unknown")
                for call in message["tool_calls"]
            ]
        if message.get("name"):
            shape["tool_name"] = message["name"]
        message_shapes.append(shape)

    tool_shapes = []
    for tool in tools:
        function = tool.get("function", {})
        parameters = function.get("parameters", {})
        properties = parameters.get("properties", {})
        tool_shapes.append({
            "name": function.get("name", "unknown"),
            "required": parameters.get("required", []),
            "properties": {name: value.get("type", "unknown") for name, value in properties.items()},
        })

    return {
        "adapter": "openai_compat",
        "requested_model": model,
        "request": {
            "message_count": len(messages),
            "messages": message_shapes,
            "tool_choice": "auto" if tools else "not_sent",
            "tool_count": len(tools),
            "tool_names": [item["name"] for item in tool_shapes],
            "tool_shapes": tool_shapes,
            "tool_schema_sha256": _sha256_json(tools),
        },
    }


def _numeric_fields(value: dict, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        return {}
    return {
        key: item for key, item in value.items()
        if key in allowed and isinstance(item, (int, float)) and not isinstance(item, bool)
    }


class OpenAICompatError(RuntimeError):
    """OpenAI-compatible request/response error with content-free diagnostics."""

    def __init__(self, message: str, diagnostics: dict):
        super().__init__(message)
        self.diagnostics = diagnostics


def _require_safe_url(url: str) -> None:
    """Sin cifrar solo se habla con la propia máquina o red: viajan la clave y el código analizado."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme == "https" and host:
        return
    try:
        own = _is_private(host)
    except ValueError:
        # Un nombre sin puntos es un servicio de Docker o un equipo de la red local.
        own = host == "host.docker.internal" or bool(re.fullmatch(r"[a-z][a-z0-9_-]*", host))
    if parts.scheme != "http" or not own:
        raise ValueError("La dirección del modelo debe usar https:// "
                         "(http:// solo se permite en este equipo o en la red local).")


class OpenAICompatAdapter(LLMAdapter):
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str = "",
        tool_call_max_tokens: int | None = None,
        temperature: float | None = None,
        request_timeout: float = 120,
    ):
        _require_safe_url(base_url)
        base_url = base_url.rstrip("/")
        if base_url.endswith("/v1"):
            base_url = base_url[: -len("/v1")]
        self._base_url = base_url
        self._model = model
        self._api_key = api_key
        self._tool_call_max_tokens = tool_call_max_tokens
        self._temperature = temperature
        self._request_timeout = request_timeout

    def supports_tools(self) -> bool:
        return True

    def chat(self, messages: list[Message], tools: list = None) -> Message:
        started = time.perf_counter()
        oai_messages = [{"role": "system", "content": _SYSTEM}]
        pending_ids: list[str] = []
        call_count = 0  # el id no puede repetirse entre rondas: hay proveedores que lo rechazan

        for m in messages:
            if m.role == "user":
                pending_ids = []
                oai_messages.append({"role": "user", "content": m.content})
            elif m.role == "assistant":
                if m.tool_calls:
                    pending_ids = []
                    tool_calls_payload = []
                    for tc in m.tool_calls:
                        call_id = tc.get("id") or f"call_{call_count}"
                        call_count += 1
                        pending_ids.append(call_id)
                        tool_calls_payload.append({
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": tc["name"],
                                "arguments": json.dumps(tc.get("args") or {}),
                            },
                        })
                    oai_messages.append({
                        "role": "assistant", "content": None,
                        "tool_calls": tool_calls_payload,
                    })
                else:
                    pending_ids = []
                    oai_messages.append({"role": "assistant", "content": m.content or ""})
            elif m.role == "tool" and m.tool_results:
                if not pending_ids:
                    text = "\n".join(f"{tr['name']}: {tr['content']}" for tr in m.tool_results)
                    oai_messages.append({"role": "user", "content": text})
                else:
                    for index, tr in enumerate(m.tool_results):
                        call_id = pending_ids[index] if index < len(pending_ids) else f"call_{index}"
                        oai_messages.append({
                            "role": "tool",
                            "tool_call_id": call_id,
                            "name": tr["name"],
                            "content": tr["content"],
                        })
                    pending_ids = []

        openai_tools = []
        payload = {"model": self._model, "messages": oai_messages}
        if self._temperature is not None:
            payload["temperature"] = self._temperature
        if tools:
            openai_tools = [_to_openai_tool(t) for t in tools]
            payload["tools"] = openai_tools
            payload["tool_choice"] = "auto"
            if self._tool_call_max_tokens is not None:
                payload["max_tokens"] = self._tool_call_max_tokens
        diagnostics = _request_metadata(self._model, oai_messages, openai_tools)

        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        try:
            resp = requests.post(
                f"{self._base_url}/v1/chat/completions", json=payload,
                headers=headers, timeout=self._request_timeout,
                allow_redirects=False,  # podría llevar el código a otro sitio
            )
            response_status = getattr(resp, "status_code", None)
            diagnostics["http_status"] = response_status if isinstance(response_status, int) else None
            resp.raise_for_status()
            body = resp.json()
        except ValueError as exc:
            diagnostics.update({
                "latency_seconds": round(time.perf_counter() - started, 3),
                "error_kind": "invalid_json_response",
                "error_type": type(exc).__name__,
            })
            raise OpenAICompatError("OpenAI-compatible server returned invalid JSON.", diagnostics) from exc
        except requests.RequestException as exc:
            response = getattr(exc, "response", None)
            response_status = getattr(response, "status_code", diagnostics.get("http_status"))
            diagnostics.update({
                "latency_seconds": round(time.perf_counter() - started, 3),
                "error_kind": "http_or_transport_error",
                "http_status": response_status if isinstance(response_status, int) else None,
                "error_type": type(exc).__name__,
            })
            raise OpenAICompatError(
                f"OpenAI-compatible request failed ({type(exc).__name__}).", diagnostics
            ) from exc

        diagnostics.update({
            "latency_seconds": round(time.perf_counter() - started, 3),
            "response_id": body.get("id") if isinstance(body, dict) else None,
            "served_model": body.get("model") if isinstance(body, dict) else None,
            "system_fingerprint": body.get("system_fingerprint") if isinstance(body, dict) else None,
            "usage": _numeric_fields(body.get("usage", {}), {
                "prompt_tokens", "completion_tokens", "total_tokens",
            }) if isinstance(body, dict) else {},
            "timings": _numeric_fields(body.get("timings", {}), {
                "prompt_n", "predicted_n", "prompt_ms", "predicted_ms",
                "prompt_per_second", "predicted_per_second",
            }) if isinstance(body, dict) else {},
        })

        choices = body.get("choices") if isinstance(body, dict) else None
        if not choices:
            provider_error = body.get("error", {}) if isinstance(body, dict) else {}
            provider_message = provider_error.get("message") if isinstance(provider_error, dict) else None
            diagnostics.update({
                "error_kind": "missing_choices",
                "provider_error_code": provider_error.get("code") if isinstance(provider_error, dict) else None,
                "response_kind": "invalid_response",
            })
            raise OpenAICompatError(
                f"Respuesta inesperada del adapter OpenAI-compat (sin choices): "
                f"{str(provider_message)[:200] if provider_message else 'sin detalle del proveedor'}",
                diagnostics,
            )

        choice = choices[0]
        if not isinstance(choice, dict):
            diagnostics.update({"error_kind": "invalid_choice_shape", "response_kind": "invalid_response"})
            raise OpenAICompatError("Respuesta OpenAI-compatible con choice inválido.", diagnostics)
        message = choice.get("message") or {}
        if not isinstance(message, dict):
            diagnostics.update({"error_kind": "invalid_message_shape", "response_kind": "invalid_response"})
            raise OpenAICompatError("Respuesta OpenAI-compatible con message inválido.", diagnostics)

        raw_tool_calls = message.get("tool_calls") or []
        parsed_tool_calls = []
        tool_call_diagnostics = []
        parse_errors = []
        for index, call in enumerate(raw_tool_calls):
            function = call.get("function", {}) if isinstance(call, dict) else {}
            if not isinstance(function, dict):
                function = {}
            name = function.get("name")
            raw_arguments = function.get("arguments", "")
            serialized_arguments = raw_arguments if isinstance(raw_arguments, str) else json.dumps(
                raw_arguments, ensure_ascii=False, sort_keys=True, default=str,
            )
            call_diagnostic = {
                "index": index,
                "name": name,
                "argument_chars": len(serialized_arguments),
                "arguments_sha256": hashlib.sha256(serialized_arguments.encode("utf-8")).hexdigest(),
            }
            try:
                arguments = raw_arguments if isinstance(raw_arguments, dict) else json.loads(raw_arguments)
                if not isinstance(arguments, dict):
                    raise TypeError("tool arguments must decode to an object")
                if not isinstance(name, str) or not name:
                    raise ValueError("tool name is missing")
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                call_diagnostic["parse_status"] = "error"
                call_diagnostic["parse_error_type"] = type(exc).__name__
                parse_errors.append(index)
            else:
                call_diagnostic["parse_status"] = "ok"
                parsed_tool_calls.append({"name": name, "args": arguments})
            tool_call_diagnostics.append(call_diagnostic)

        content = message.get("content") or ""
        if not isinstance(content, str):
            content = str(content)
        diagnostics.update({
            "finish_reason": choice.get("finish_reason"),
            "response_kind": (
                "tool_calls" if raw_tool_calls else "assistant_text" if content.strip() else "empty"
            ),
            "content_chars": len(content),
            "content_sha256": hashlib.sha256(content.encode("utf-8")).hexdigest(),
            "tool_call_count": len(raw_tool_calls),
            "tool_calls": tool_call_diagnostics,
            "refusal_present": bool(message.get("refusal")),
        })

        if parse_errors:
            diagnostics.update({"error_kind": "malformed_tool_arguments", "malformed_tool_call_indices": parse_errors})
            raise OpenAICompatError("La respuesta contiene argumentos de herramienta inválidos.", diagnostics)

        usage = diagnostics.get("usage", {})
        token_usage = TokenUsage(
            input_tokens=usage.get("prompt_tokens", 0),
            output_tokens=usage.get("completion_tokens", 0),
        ) if usage else None
        return Message(
            role="assistant",
            content="" if parsed_tool_calls else content,
            tool_calls=parsed_tool_calls or None,
            token_usage=token_usage,
            provider_metadata=diagnostics,
        )
