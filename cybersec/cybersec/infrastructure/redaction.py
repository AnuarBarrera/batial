"""Detecta y oculta secretos antes de que un fragmento salga del servidor.

Es una red de seguridad por patrones, no una garantía: un secreto con un nombre
o formato no previsto puede pasar.
"""
import re
from pathlib import Path

_ENV_SAFE_VALUES = {"", "true", "false", "yes", "no", "0", "1", "none", "null", "*",
                    "localhost", "127.0.0.1", "development", "production", "staging"}


def _is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return name.startswith(".env") or path.suffix.lower() == ".env"


_ENV_LINE = re.compile(r'^([ \t]*(?:export[ \t]+)?)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$')


def _has_closing_quote(text: str, quote: str) -> bool:
    if len(quote) > 1:
        return quote in text
    escaped = False
    for ch in text:
        if quote == '"' and escaped:
            escaped = False
            continue
        if quote == '"' and ch == "\\":
            escaped = True
            continue
        if ch == quote:
            return True
    return False


def _redact_env_values(content: str) -> str:
    lines = []
    open_quote: str | None = None
    continued = False
    for line in content.splitlines():
        if continued:  # la línea anterior terminó en "\\": esto sigue siendo su valor
            continued = line.rstrip().endswith("\\")
            lines.append(MARK if line.strip() else line)
            continue
        if open_quote is not None:
            if _has_closing_quote(line, open_quote):
                open_quote = None
            lines.append(MARK if line.strip() else line)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            lines.append(line)
            continue
        m = _ENV_LINE.match(line)
        if m:
            prefix, key, raw_value = m.group(1), m.group(2), m.group(3).strip()
            if raw_value.startswith(('"""', "'''")):
                quote = raw_value[:3]
                if not _has_closing_quote(raw_value[3:], quote):
                    open_quote = quote
            elif raw_value.startswith(('"', "'")):
                quote = raw_value[0]
                if not _has_closing_quote(raw_value[1:], quote):
                    open_quote = quote
            continued = open_quote is None and raw_value.endswith("\\")
            unquoted = raw_value.strip('"').strip("'").lower()
            if open_quote is None and (unquoted in _ENV_SAFE_VALUES or _PLACEHOLDER.fullmatch(unquoted)):
                lines.append(line)
            else:
                lines.append(f"{prefix}{key}={MARK}")
        else:
            lines.append(line)
    return "\n".join(lines)


MARK = "[REDACTED]"
# Lista cerrada: el valor COMPLETO debe ser un ejemplo inconfundible; ante la duda se oculta.
_PLACEHOLDER = re.compile(
    r"your(?:[-_]?(?:own|api|app|access|private|secret|auth|key|token|password|here))+"
    r"|(?:test|fake|dummy|example|mock)[-_](?:api[-_]?)?(?:key|token)(?:[-_]\d{1,3})?|x{6,}", re.I)
# El nombre se busca una sola vez por palabra: reintentar en cada letra congelaría líneas hostiles.
_NAME = (r"(?<![\w.-])(?=[\w.-]*?(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credential|"
         r"contrase(?:ñ|n)a|clave))[\w.-]+")
_QUOTED = re.compile(rf"""(?i){_NAME}["']?\s*(?:[:=]|:[ \t]*[\w(&][\w.\[\]|,?&<>() \t]{{0,80}}=)\s*[rbuf]?(["'])(?P<v>(?:\\.|(?!\1)[^\n\\]){{6,}})\1""")
_SEP = r"""["']?\s*(?:[:=]|:[ \t]*[\w(&][\w.\[\]|,?&<>() \t]{0,80}=)\s*[rbuf]?"""
_TRIPLE = re.compile(rf"""(?is){_NAME}{_SEP}(\"{{3}}|'{{3}})(?P<v>.{{1,2000}}?)\1""")
_VALUE = r"""(["'])(?P<v>(?:\\.|(?!\1)[^\n\\]){%s})\1"""
# os.getenv("X", "valor"), dict.get("x", "valor")...
_DEFAULT = r"""(?i)\b(?:getenv|get|pop|setdefault)\(\s{0,200}["']%s["']\s{0,200},\s{0,200}(?:default\s{0,9}=\s{0,9})?[rbuf]?"""
_FALLBACK = re.compile(_DEFAULT % _NAME + _VALUE % "6,")
# Una contraseña corta también lo es, pero solo si el nombre termina diciendo que es una contraseña.
_PASSWORD = r"(?<![\w.-])[\w.-]{0,80}(?:password|passwd|pwd|contrase(?:ñ|n)a)(?![\w.-])"
_SHORT = re.compile(rf"(?i){_PASSWORD}{_SEP}" + _VALUE % "3,5")
_SHORT_FALLBACK = re.compile(_DEFAULT % _PASSWORD + _VALUE % "3,5")
_PLAIN = re.compile(rf"""(?im)^[ \t]*(?:-[ \t]*|export[ \t]+)?["']?{_NAME}["']?[ \t]*[:=][ \t]*"""
                    r"""(?P<v>\$\([^()\n]*\)|[^\s"'#,{\[]\S{5,})""")
_DOCKER = re.compile(rf"""(?i)(?<=[ \t]){_NAME}=(?P<v>[^\s"'#,{{\[]\S{{5,}})""")
_DOCKER_SPACED = re.compile(rf"""(?im)^[ \t]*ENV[ \t]+{_NAME}[ \t]+(?P<v>[^\s=].{{5,}})""")
_KNOWN = re.compile(r"(?P<v>AKIA[0-9A-Z]{16}|AIza[\w-]{30,}|gh[pousr]_\w{30,}|github_pat_\w{30,}|"
                    r"sk-[\w-]{20,}|xox[abprs]-[\w-]{10,}|eyJ[\w-]{10,1000}\.[\w-]{10,}\.[\w-]{10,})")
_URL = re.compile(r"://[^\s:/@\"']*:(?P<v>[^\s@/\"']{3,})@")
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?P<v>.*?)(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_PLAIN_SUFFIXES = {".yml", ".yaml", ".ini", ".cfg", ".conf", ".toml", ".properties", ".sh", ".env"}
_SHELL_SUFFIXES = {".sh", ".env", ".yml", ".yaml", ".conf"}


def _is_dockerfile(path: str) -> bool:
    name = Path(path).name.lower()
    return name.startswith(("dockerfile", "containerfile")) or name.endswith(".dockerfile")


_WORDS = re.compile(r"true|false|none|null|redacted|changeme|/run/secrets/.*|env[:.].*", re.I)
# ${VAR:-valor} no está: ese valor por defecto puede ser un secreto escrito.
_REFERENCE = re.compile(r"\$\{\w[\w.]*(?::?\?[^{}]*|:?-)?\}|\{\{[^{}]*\}\}|(?<!\$)\{[^{}]*\}|<[^<>]*>|%\(\w+\)[sdr]|%[sdr]|"
                        r"\$\([^()]*\)|\$[A-Z_][A-Z0-9_]*\b|\[REDACTED\]")
_SHELL_VAR = re.compile(r"\$[A-Za-z_]\w*")


def _is_reference(path: str, value: str) -> bool:
    """Solo si TODO el valor remite a otro sitio; ante la duda es un secreto y se oculta."""
    if _WORDS.fullmatch(value):
        return True
    rest = _REFERENCE.sub("", value)
    if Path(path).suffix.lower() in _SHELL_SUFFIXES or _is_dockerfile(path):
        rest = _SHELL_VAR.sub("", rest)
    return rest != value and not re.search(r"\w", re.sub(r"^(?:Bearer|Basic|Token)\s", "", rest))


def _matches(path: str, text: str) -> list[tuple[int, int]]:
    """Tramos con secretos, en orden y sin solaparse."""
    patterns = [_QUOTED, _TRIPLE, _FALLBACK, _SHORT, _SHORT_FALLBACK, _KNOWN, _URL, _PEM]
    if _is_dockerfile(path):
        patterns += [_PLAIN, _DOCKER, _DOCKER_SPACED]
    elif Path(path).suffix.lower() in _PLAIN_SUFFIXES or Path(path).name.lower().startswith(".env"):
        patterns.append(_PLAIN)
    spans: list[tuple[int, int]] = []
    for start, end in sorted(m.span("v") for pattern in patterns for m in pattern.finditer(text)
                             if pattern in (_PEM, _KNOWN) or not _is_reference(path, m.group("v"))):
        if spans and start < spans[-1][1]:
            spans[-1] = (spans[-1][0], max(end, spans[-1][1]))
        else:
            spans.append((start, end))
    return spans


def has_known_format(text: str) -> bool:
    """Clave con formato inconfundible (AWS, Google, GitHub, llave privada...)."""
    return bool(_KNOWN.search(text) or "PRIVATE KEY-----" in text)


def find_secrets(path: str, text: str) -> list[int]:
    """Líneas (desde 1) con un posible secreto escrito en el archivo."""
    lines, line, last = set(), 1, 0
    for start, _ in _matches(path, text):
        line += text.count("\n", last, start)
        last = start
        lines.add(line)
    return sorted(lines)


def redact(path: str, text: str) -> str:
    """Oculta secretos conservando el número de líneas; los ejemplos inconfundibles quedan a la vista."""
    if _is_env_file(Path(path)):
        text = _redact_env_values(text)
    out, last = [], 0
    for start, end in _matches(path, text):
        if _PLACEHOLDER.fullmatch(text, start, end):
            continue
        out += [text[last:start], MARK, "\n" * text.count("\n", start, end)]
        last = end
    return "".join(out) + text[last:]


def redact_for_scan(path: Path, text: str) -> str:
    """redact() para un archivo que lee `scan`; un enlace vale lo que vale su destino."""
    real = Path(path).resolve()
    if _is_env_file(Path(path)) and not _is_env_file(real):
        text = _redact_env_values(text)
    text = redact(str(real), text)
    # En la documentación las claves suelen ir sin comillas ("- password: valor").
    return redact("x.yml", text) if real.suffix.lower() == ".md" else text


_LOG_PATTERNS = [
    re.compile(rf"""(?i){_NAME}["']?[=:]\s*["']?(?P<v>[^\s&"']+)"""),
    re.compile(rf"""(?i)(?<!\S)(?=-){_NAME}\s+["']?(?P<v>[^\s"'-][^\s"']*)"""),
    re.compile(r"(?i)\b(?:bearer|basic)\s+(?P<v>[^\s\"']+)"),
]


def redact_log_line(line: str) -> str:
    """En un log no hay comillas ni formato fijo: cuentan los parámetros de URL y de comandos."""
    line = redact("x", line)
    for pattern in _LOG_PATTERNS:
        line = pattern.sub(lambda m: m.group()[:m.start("v") - m.start()] + MARK, line)
    return line


def redact_bandit(rule: str, text: str) -> str:
    """El mensaje de estas reglas cita la contraseña encontrada."""
    return re.sub(r"'.*'", f"'{MARK}'", text, flags=re.DOTALL) if rule in ("B105", "B106", "B107") else text
