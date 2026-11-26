from .log_analyzer import LogAnalyzerTool
from .port_scanner import PortScannerTool
from .dep_checker import DependencyCheckerTool
from .code_reader import CodeReaderTool, ListCodeFilesTool
from .config_checker import ConfigCheckerTool
from .static_analyzer import StaticAnalyzerTool
from .osv_advisory import OsvAdvisoryTool, OsvManifestAdvisoryTool

TOOL_SCHEMAS = [
    {
        "name": "analyze_logs",
        "description": "Analiza archivos de log (auth.log, syslog, nginx, apache) buscando brute force SSH, IPs repetidas y errores HTTP 5xx.",
        "parameters": {
            "log_files": {"type": "array", "description": "Lista de rutas absolutas a archivos de log", "required": True},
        },
    },
    {
        "name": "scan_ports",
        "description": "Escanea los top 1000 puertos TCP con nmap. Detecta puertos abiertos y servicios sensibles expuestos.",
        "parameters": {
            "host": {"type": "string", "description": "IP o hostname a escanear (ej. localhost, 192.168.1.1)", "required": True},
        },
    },
    {
        "name": "check_dependencies",
        "description": "Audita paquetes declarados en manifiestos pip/npm con pip-audit y npm audit. El resultado describe manifiestos resueltos, no paquetes instalados en un runtime.",
        "parameters": {
            "package_managers": {"type": "array", "description": "Lista de gestores a revisar: ['pip', 'npm']"},
        },
    },
    {
        "name": "lookup_dependency_advisories",
        "description": "Consulta OSV.dev para un nombre de paquete, ecosistema (usa PyPI para pip) y versión exacta; no uses el nombre del manifiesto ni la versión de corrección. Devuelve IDs y referencias de advisories. Un resultado vacío no prueba seguridad ni confirma que el paquete esté instalado.",
        "parameters": {
            "package": {"type": "string", "description": "Nombre exacto del paquete en su ecosistema", "required": True},
            "ecosystem": {"type": "string", "description": "Ecosistema OSV, por ejemplo PyPI o npm", "required": True},
            "version": {"type": "string", "description": "Versión exacta observada en el manifiesto o inventario identificado", "required": True},
        },
    },
    {
        "name": "lookup_manifest_advisories",
        "description": "Lee un manifiesto requirements*.txt dentro del target, extrae cada pin package==version y consulta OSV.dev de forma determinista para cada versión declarada. Preferir esta tool para auditar dependencias de un manifiesto. No afirma qué está instalado en runtime.",
        "parameters": {
            "manifest_path": {"type": "string", "description": "Ruta al manifiesto requirements*.txt existente dentro del code_directory", "required": True},
        },
    },
    {
        "name": "list_code_files",
        "description": "Lista archivos de código fuente dentro de un directorio (recursivo, excluye .git/node_modules/venv/etc.). "
                        "Úsalo primero para descubrir qué archivos existen antes de leerlos con read_code_snippet.",
        "parameters": {
            "directory": {"type": "string", "description": "Ruta absoluta al directorio de código a listar", "required": True},
        },
    },
    {
        "name": "read_code_snippet",
        "description": "Lee un archivo de código fuente (.py, .js, .ts, .go, .sh, .env, .conf, .yaml, etc.) para análisis estático.",
        "parameters": {
            "file_path": {"type": "string", "description": "Ruta absoluta al archivo a analizar", "required": True},
        },
    },
    {
        "name": "check_configs",
        "description": "Revisa configuración SSH (sshd_config), permisos de /etc/passwd y /etc/shadow, y estado del firewall (ufw/iptables).",
        "parameters": {
            "ssh_config_path": {"type": "string", "description": "Ruta al sshd_config (default: /etc/ssh/sshd_config)"},
        },
    },
    {
        "name": "scan_code_security",
        "description": "Análisis estático de seguridad con bandit sobre un directorio de código: detecta de forma "
                        "determinista secretos hardcodeados, funciones peligrosas (eval/exec, shell=True), "
                        "criptografía débil, SQL injection y otros patrones inseguros, con severidad por hallazgo.",
        "parameters": {
            "directory": {"type": "string", "description": "Ruta absoluta al directorio de código a analizar", "required": True},
        },
    },
    {
        "name": "note_context",
        "description": "Registra un hecho de contexto del proyecto relevante para el "
                        "análisis o para parches futuros (ej. arquitectura real: "
                        "monolito/microservicios/contenedor único, ambiente: desarrollo/"
                        "producción, forma de despliegue: Docker/systemd/bare metal). "
                        "Úsala cuando descubras algo que, de no quedar anotado, podría "
                        "hacer que un hallazgo o un parche asuma un contexto incorrecto. "
                        "No la uses para hallazgos de seguridad — esos van en HALLAZGOS_JSON.",
        "parameters": {
            "note": {"type": "string", "description": "Hecho de contexto, breve y concreto (una oración)", "required": True},
        },
    },
]

_REGISTRY = None


def get_registry() -> dict:
    global _REGISTRY
    if _REGISTRY is None:
        _REGISTRY = {
            "analyze_logs": LogAnalyzerTool(),
            "scan_ports": PortScannerTool(),
            "check_dependencies": DependencyCheckerTool(),
            "read_code_snippet": CodeReaderTool(),
            "list_code_files": ListCodeFilesTool(),
            "check_configs": ConfigCheckerTool(),
            "scan_code_security": StaticAnalyzerTool(),
            "lookup_dependency_advisories": OsvAdvisoryTool(),
            "lookup_manifest_advisories": OsvManifestAdvisoryTool(),
        }
    return _REGISTRY


def get_tool(name: str):
    return get_registry().get(name)


# --- Schemas del supervisor fuerte (tool virtual solo) ---
# En el MVP Compose el supervisor solo ve request_evidence(request, reason).
# No ve schemas ejecutables ni note_context.
SUPERVISOR_TOOL_SCHEMAS: list[dict] = [
    {
        "name": "request_evidence",
        "description": "Pide evidencia adicional para completar el análisis de seguridad. "
                       "Usa esta tool cuando necesites más información antes de emitir el informe final.",
        "parameters": {
            "request": {
                "type": "string",
                "description": "Qué evidencia se necesita (ej. 'lista de archivos de código', "
                               "'contenido de src/auth.py', 'advisories de requests==2.28.0')",
                "required": True,
            },
            "reason": {
                "type": "string",
                "description": "Por qué se necesita esa evidencia y qué hallazgo o cobertura permite completar",
                "required": True,
            },
        },
    },
]


# --- Schemas del router LFM3 (allowlist de 4 herramientas de follow-up) ---
# No incluye baseline scanners (scan_code_security, check_dependencies), ni note_context,
# ni tools de red/host/config.
ROUTER_TOOL_SCHEMAS: list[dict] = [
    s for s in TOOL_SCHEMAS if s["name"] in {
        "list_code_files",
        "read_code_snippet",
        "lookup_dependency_advisories",
        "lookup_manifest_advisories",
    }
]


def get_supervisor_tool_schemas() -> list[dict]:
    """Schemas que ve el supervisor fuerte: solo request_evidence."""
    return SUPERVISOR_TOOL_SCHEMAS


def get_router_tool_schemas() -> list[dict]:
    """Schemas que ve el router LFM3: allowlist de 4 herramientas de follow-up."""
    return ROUTER_TOOL_SCHEMAS


def get_tool_schemas() -> list[dict]:
    """Todos los schemas (mantido por compatibilidad con el modo no-LFM3)."""
    return TOOL_SCHEMAS
        