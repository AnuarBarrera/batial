"""Respeta los límites por minuto de un proveedor esperando antes de cada llamada."""
import time
from collections import deque
from collections.abc import Callable

from cybersec.domain.llm_adapter import LLMAdapter, Message

WINDOW = 60.0
_TOKENS_PER_CHAR = 0.4  # prudente hasta conocer el valor real (en código se midió 0.34)


class RateLimiter:
    """Ventana móvil compartida por todos los modelos que gastan la misma cuota."""

    def __init__(self, max_rpm: int | None = None, max_tpm: int | None = None,
                 on_wait: Callable[[str], None] = lambda message: None,
                 clock: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None):
        self._rpm, self._tpm, self._notify = max_rpm, max_tpm, on_wait
        self._clock, self._sleep = clock or time.monotonic, sleep or time.sleep
        self._calls: deque[tuple[float, int]] = deque()
        self._ratio = _TOKENS_PER_CHAR

    def _delay(self, tokens: int) -> float:
        now = self._clock()
        while self._calls and now - self._calls[0][0] >= WINDOW:
            self._calls.popleft()
        calls = list(self._calls)
        # Cuántas de las más antiguas deben salir de la ventana para que quepa esta petición.
        for expired in range(len(calls) + 1):
            rest = calls[expired:]
            fits = ((not self._rpm or len(rest) < self._rpm)
                    and (not self._tpm or sum(t for _, t in rest) + tokens <= self._tpm))
            if fits or not rest:  # mayor que el límite: solo puede intentarse con la ventana vacía
                break
        return calls[expired - 1][0] + WINDOW - now if expired else 0.0

    def run(self, chars: int, call: Callable[[], Message]) -> Message:
        estimate = int(chars * self._ratio)
        delay = self._delay(estimate)
        if delay > 0:
            self._notify(f"Esperando {delay:.0f} s por el límite por minuto (~{estimate:,} tokens por enviar)...")
            self._sleep(delay)
        try:
            message = call()
        except Exception:
            self._calls.append((self._clock(), estimate))
            raise
        real = message.token_usage.input_tokens if message.token_usage else estimate
        if chars and real:
            self._ratio = max(real / chars * 1.05, 0.2)
        # Se anota al terminar: los reintentos internos pueden enviarla más tarde de lo previsto.
        self._calls.append((self._clock(), real))
        message.provider_metadata = {**(message.provider_metadata or {}), "rate_limit_wait_seconds": round(delay, 1)}
        return message


class RateLimitedAdapter(LLMAdapter):
    def __init__(self, adapter: LLMAdapter, limiter: RateLimiter):
        self._adapter, self._limiter = adapter, limiter

    def supports_tools(self) -> bool:
        return self._adapter.supports_tools()

    def chat(self, messages: list[Message], tools: list | None = None) -> Message:
        chars = len(str(tools or "")) + sum(
            len(m.content or "") + len(str(m.tool_calls or "")) + sum(len(r["content"]) for r in m.tool_results or [])
            for m in messages)
        return self._limiter.run(chars, lambda: self._adapter.chat(messages, tools=tools))
