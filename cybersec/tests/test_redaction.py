"""El filtro que oculta secretos antes de que el código salga del servidor. Todos los valores son ficticios."""
import time

import pytest

from cybersec.infrastructure.redaction import find_secrets, redact


@pytest.mark.parametrize("path,line,secret", [
    ("a.py", "password = 'Fict$icia99x'", "icia99x"),
    ("a.py", "password = 'Fict%icia(99)'", "icia(99)"),
    ("a.py", "password = 'Fict{icia}<99>'", "icia}<99>"),
    ("a.py", "password = '$ficticia99'", "ficticia99"),
    ("a.py", "password = \"Fict'icia99\"", "icia99"),
    ("a.py", "password = 'Fict\\'icia99'", "icia99"),
    ("a.py", "url = 'postgres://app:Fic%40ticia9@db/x'", "ticia9"),
    ("a.yml", "password: Ficticia#99xyz", "99xyz"),
    ("a.yml", "password: Ficti,cia99xyz", "cia99xyz"),
    ("a.yml", "password: Fic$(ticia99", "ticia99"),
    ("a.yml", "password: ${DB_PASSWORD:-Ficticia99}", "Ficticia99"),
    ("Dockerfile", "ENV API_TOKEN=Ficticia99", "Ficticia99"),
    ("Dockerfile", "ENV API_TOKEN Ficticia99", "Ficticia99"),
    ("Dockerfile", "ENV PORT=80 API_TOKEN=Ficticia99 MODO=x", "Ficticia99"),
    ("Dockerfile", "arg db_password=Ficticia99", "Ficticia99"),
    ("Dockerfile", "RUN ./instalar --token=Ficticia99", "Ficticia99"),
    ("docker/app.Dockerfile", "ENV API_TOKEN=Ficticia99", "Ficticia99"),
    ("a.py", "u = 'redis://:Ficticia99@host/0'", "Ficticia99"),
])
def test_secrets_with_symbols_are_redacted(path, line, secret):
    assert secret not in redact(path, line)
    assert find_secrets(path, line) == [1]


@pytest.mark.parametrize("path,line", [
    ("a.yml", "password: ${DB_PASSWORD}"),
    ("a.yml", "password: ${DB_PASSWORD:-}"),
    ("a.yml", "password: ${DB_PASSWORD:?falta}"),
    ("a.yml", "password: {{ vault_password }}"),
    ("a.yml", 'password: "{{ vault_password }}"'),
    ("Dockerfile", "ENV API_TOKEN=${API_TOKEN}"),
    ("Dockerfile", "ENV API_TOKEN=$api_token"),
    ("Dockerfile", "ENV API_TOKEN_FILE=/run/secrets/token"),
    ("Dockerfile", "ARG API_TOKEN"),
    ("Dockerfile", "RUN --mount=type=secret,id=token ./instalar"),
    ("a.py", "u = f'redis://:{password}@host/0'"),
    ("a.sh", 'TOKEN="$token_del_entorno"'),
    ("a.sh", "TOKEN=$(cat /run/secrets/token)"),
    ("a.py", 'password = f"{settings.password}"'),
    ("a.py", 'token = f"Bearer {token}"'),
    ("a.py", 'password = "%(password)s"'),
    ("a.py", "url = f'postgres://{user}:{password}@{host}/x'"),
    ("a.py", 'api_key = "<tu-clave-aqui>"'),
])
def test_pure_references_are_not_secrets(path, line):
    assert find_secrets(path, line) == []


def test_overlapping_secrets_leave_no_remains():
    out = redact("a.py", "password='postgres://u:Fic99@host/Ficticia'")
    assert out == "password='[REDACTED]'"


@pytest.mark.parametrize("text", [
    "a-" * 50_000, "pwd" * 30_000, "\n" * 100_000, "eyJ" * 30_000, "password " + " " * 100_000,
    "pwd=" * 25_000, "://a" * 25_000, "${" * 50_000, 'pwd="' + "{" * 50_000 + '"', 'pwd="\\"' * 15_000,
    'pwd="' + "{a}" * 30_000 + 'x"', 'pwd="' + " " * 50_000 + 'x"', "ENV pwd" + " " * 100_000, " pwd=a" * 15_000
], ids=range(14))
@pytest.mark.parametrize("path", ["a.yml", "Dockerfile"])
def test_hostile_lines_do_not_freeze_the_review(path, text):
    start = time.perf_counter()
    redact(path, text)
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("value", [
    "yourapikey", "your-api-key", "YOUR_API_KEY", "your-secret-key-here", "test-key-123", "fake_token", "xxxxxxxx",
])
def test_obvious_placeholders_stay_visible(value):
    assert redact(".env.example", f"MAILGUN_API_KEY={value}") == f"MAILGUN_API_KEY={value}"
    assert redact("config.py", f'API_KEY = "{value}"') == f'API_KEY = "{value}"'


@pytest.mark.parametrize("value", [
    "yourapikey9f3kq81z", "test-key-8f3a9c1b", "your-Tr0ub4dor", "test-password", "example2026!", "xxxxxxxxA1",
    "sk-test-key-your-api-key-000", "yourapikey hunter2x",
])
def test_anything_that_could_be_real_stays_hidden(value):
    for path, text in ((".env.example", f"MAILGUN_API_KEY={value}"), ("config.py", f'API_KEY = "{value}"')):
        assert value not in redact(path, text)


def test_placeholders_are_still_reported_by_find_secrets():
    # Un "your-secret-key" olvidado en producción sigue siendo un problema.
    assert find_secrets("settings.py", 'SECRET_KEY = "your-secret-key"') == [1]
