"""Prioridad local con un modelo de decisión (d1-2B) servido por llama.cpp.

El puntaje solo ordena la cola. Nunca da un fragmento por seguro.
"""
import ipaddress
import logging
import socket
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)
QUESTION = ("Does this file contain an exploitable security vulnerability? Judge only the code shown; "
            "do not assume problems in code that is not shown.")


def _post(url: str, body: dict, timeout: float) -> dict:
    # Se comprueba en cada envío: el nombre puede resolver distinto que al empezar.
    if not _is_local(urlparse(url).hostname or ""):
        raise ValueError("el modelo local ya no está en la red privada")
    response = httpx.post(url, json=body, timeout=timeout, trust_env=False)
    response.raise_for_status()
    return response.json()


def _is_local(host: str) -> bool:
    try:
        return _is_private(host)
    except ValueError:
        if not host or "." in host:
            return False
    # Nombre corto (localhost, servicio de Compose) o IP escrita como número: decide a dónde lleva.
    try:
        found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError:
        return True  # sin resolver no se puede enviar nada; _post lo comprueba otra vez
    return all(_is_private(address[0]) for *_, address in found)


def _is_private(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    # Link-local incluye los metadatos de la nube (169.254.169.254).
    return ip.is_loopback or (ip.is_private and not (ip.is_unspecified or ip.is_link_local or ip.is_reserved))


class LocalRanker:
    def __init__(self, base_url: str, timeout: float = 300, post=_post):
        if not _is_local(urlparse(base_url).hostname or ""):
            raise ValueError("El modelo local debe estar en este servidor o en su red privada.")
        self._url, self._timeout, self._post = base_url.rstrip("/") + "/v1/systemone", timeout, post

    def score(self, path: str, text: str) -> float | None:
        body = {"state": f"File: {path}\n\n{text}", "questions": {"v": {"type": "noul", "instructions": QUESTION}}}
        try:
            return float(self._post(self._url, body, self._timeout)["answers"]["v"]["noul"])
        except Exception as exc:  # la prioridad es opcional: sin ella la revisión sigue
            logger.warning("Sin puntaje local para %s: %s", path, type(exc).__name__)
            return None
