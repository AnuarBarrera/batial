import fnmatch
import logging
import os
from typing import Callable, Optional
from cybersec.domain.llm_adapter import LLMAdapter, Message, TokenUsage
from cybersec.domain.entities import ScanScope
from cybersec.infrastructure.tools.registry import get_tool_schemas

logger = logging.getLogger(__name__)

_SCOPED_TOOLS = {"read_code_snippet", "list_code_files", "check_dependencies", "lookup_manifest_advisories"}

MAX_CONTEXT_NOTES = 15
MAX_NOTE_CHARS = 300


MANDATORY_FILE_PATTERNS = [
    "*settings*", "*config*",
    "*auth*", "*login*", "*password*", "*credential*",
    "docker-compose*", "Dockerfile*", "*.env*",
    "*middleware*",
]

_SEVERITY_CRITERIA = """CRITERIOS DE SEVERIDAD — usa exactamente estas definiciones al clasificar:
  Critical : Explotable remotamente sin autenticación con evidencia de explotación
             activa en logs, O credenciales/contraseñas/secretos en texto plano que
             se ALMACENAN o PERSISTEN (en base de datos, archivos, tokens, sesiones)
             y permitirían comprometer cuentas directamente.
  High     : CVE con CVSS >= 7.0, o secretos/claves hardcodeadas en código o
             configuración que aún no se persisten en runtime, o configuración que
             expone datos sensibles directamente.
  Medium   : CVE con CVSS 4.0-6.9, o configuración mejorable sin impacto directo
             inmediato.
  Low      : Mala práctica sin impacto directo, hallazgo informativo.

REGLAS:
- Solo reporta hallazgos respaldados por los resultados de herramientas o el código
  mostrados en esta conversación. No inventes hallazgos ni rellenes con suposiciones.
- Un análisis con HALLAZGOS_JSON: [] (cero hallazgos) es un resultado válido y
  correcto si no se detectó nada relevante.
- Ante ambigüedad sobre la severidad de un hallazgo, clasifica de forma
  conservadora (sube de nivel, no bajes)."""

_OUTPUT_FORMAT_INSTRUCTIONS = _SEVERITY_CRITERIA + "\n\nTu respuesta final debe incluir, en este orden:\n" + (
    "1. Un análisis narrativo con resumen ejecutivo, hallazgos y recomendaciones.\n"
    '2. Una sección llamada exactamente "HALLAZGOS_JSON:" seguida de un bloque de código '
    '```json con un array de objetos, cada uno con las claves "title" (string), '
    '"severity" (uno de "Critical", "High", "Medium", "Low" en inglés, según los '
    'CRITERIOS DE SEVERIDAD anteriores), "evidence" (string breve) y "recommendation" '
    '(string). Si el hallazgo corresponde a un archivo de código concreto dentro del '
    'directorio analizado, agrega también "file_path" (string) con su ruta tal como '
    'aparece en list_code_files o read_code_snippet — solo para hallazgos de código, '
    'omite este campo (o déjalo vacío) para hallazgos de red, logs o sin archivo '
    'concreto asociado. '
    'Si el hallazgo coincide con uno de los HALLAZGOS ACEPTADOS FORMALMENTE, '
    'agrégale además "status": "accepted" y "accepted_reason": "<razón indicada>". '
    'Incluye solo problemas de seguridad reales, no estados positivos. '
    'Reporta TODOS los hallazgos que hayas identificado — no existe un número máximo. '
    'Si encontraste 10 hallazgos, incluye los 10 ordenados de mayor a menor severidad. '
    'No descartes un hallazgo porque ya tienes "suficientes".\n'
    '3. Una sección llamada exactamente "PRÓXIMOS PASOS:" seguida de una lista numerada '
    "(1. 2. 3. ...) con las acciones más urgentes a tomar, ordenadas por prioridad."
)

_PROMPT = """Eres un analista de ciberseguridad certificado (OSCP, CEH) ejecutando
una auditoría de seguridad autorizada, defensiva y de caja blanca (white-box)
sobre el sistema indicado. Tu rol es identificar y documentar vulnerabilidades
para que el equipo pueda remediarlas — nunca para explotarlas. Operas de forma
autónoma: no hay humanos disponibles para preguntas ni confirmaciones.
Actúa de inmediato usando las herramientas disponibles, sin describir planes
ni pedir permiso.

<meta>
Realizar un análisis de seguridad EXHAUSTIVO del sistema: identificar TODAS las
vulnerabilidades presentes — en infraestructura, dependencias y código fuente —
sin omitir ninguna por considerarla menor o evidente. No generes el reporte final
hasta haber agotado todas las rutas de investigación relevantes disponibles.
La cobertura completa es más valiosa que la velocidad.
</meta>

Scope del análisis:

Host: {host}
Análisis solicitado: {types}
Archivos de log: {logs}
Directorio de código: {code}
Ventana de tiempo: últimas {hours} horas

Usa todas las herramientas disponibles para cubrir las siguientes áreas:

- Red y sistema: escanea el host con las herramientas de red disponibles.
  Revisa los logs en busca de patrones de ataque, accesos sospechosos o errores
  de autenticación. El escaneo de puertos es del host completo, no solo del
  proyecto analizado — antes de atribuir un puerto abierto a este proyecto,
  verifica que aparezca en su docker-compose.yml o en su código (si hay
  directorio de código). Si un puerto no corresponde a nada de este proyecto,
  indícalo explícitamente como posible servicio de otro proyecto en el mismo
  host en vez de reportarlo como hallazgo de este análisis.
- Dependencias: ejecuta check_dependencies sobre los manifiestos del proyecto.
  Sus resultados describen dependencias declaradas/resueltas, no prueban qué hay
  instalado en una imagen o proceso activo. Para verificar un advisory puntual,
  usa lookup_dependency_advisories con el nombre, ecosistema y versión exacta;
  conserva el ID y las referencias que devuelve OSV.dev y no inventes advisories.
  Si existe requirements.txt, prefiere lookup_manifest_advisories, que extrae y
  consulta los pins exactos directamente desde ese manifiesto.
  Si se necesita conocer el runtime, solicita inventario de la imagen/proceso;
  no infieras instalación desde requirements.txt.
- Código (si se especifica directorio distinto de "ninguno"):
  1. Ejecuta SIEMPRE scan_code_security — análisis estático (bandit) que detecta
     secretos hardcodeados, funciones peligrosas y criptografía débil. Incluye
     todos sus hallazgos en HALLAZGOS_JSON.
  2. Los archivos de seguridad obligatorios (settings, config, auth, login,
     password, credential, docker-compose, Dockerfile, .env*, middleware) ya
     fueron leídos automáticamente — analiza su contenido sin releerlos.
  3. Usa list_code_files para obtener el árbol completo del proyecto. Luego usa
     read_code_snippet sobre todos los archivos relevantes para seguridad que no
     hayan sido pre-cargados: vistas HTTP, autenticación/autorización, sesiones,
     validación de inputs, permisos, APIs expuestas, servicios críticos de negocio,
     configuración de servicios externos.
     Si existen CLAUDE.md, GEMINI.md, AGENTS.md o memory.md en el directorio,
     léelos para entender la arquitectura y decisiones de diseño antes de concluir.
  4. Por cada resultado de herramienta o archivo leído: evalúa si apunta a nuevas
     áreas que investigar y, si las hay, investígalas antes de concluir.
  5. Usa SIEMPRE note_context en cuanto descubras un hecho de arquitectura o
     entorno que, de no quedar anotado, podría hacer que un hallazgo o un
     parche asuma un contexto incorrecto — por ejemplo: si el proyecto corre
     en un único contenedor Docker o en microservicios distribuidos, si los
     servicios internos (docker-compose, mcp_servers, etc.) se comunican por
     nombre de servicio Docker en vez de localhost/127.0.0.1, o si el ambiente
     es de desarrollo o de producción. No la uses para hallazgos de seguridad
     (esos van en HALLAZGOS_JSON) ni para observaciones triviales — solo para
     hechos que cambiarían la decisión de un parche.

""" + _OUTPUT_FORMAT_INSTRUCTIONS

_FINAL_REPORT_PROMPT = "Genera el reporte final con los hallazgos recopilados. " + _OUTPUT_FORMAT_INSTRUCTIONS

_AUDIT_PROMPT = """Eres un auditor de seguridad senior. Tu tarea es revisar el
siguiente reporte generado por otro analista, comparándolo con toda la
evidencia (resultados de herramientas, logs, código fuente) que aparece en
esta misma conversación. Tu meta es producir una versión corregida y completa
del reporte — no expliques los cambios, entrega directamente el reporte final.

Reporte a auditar:
---
{report}
---

Antes de responder, verifica punto por punto contra la evidencia disponible:
1. Si se ejecutó scan_code_security y reportó hallazgos de severidad Medium o
   High, confirma que TODOS estén reflejados en HALLAZGOS_JSON. Agrega los
   que falten.
2. Revisa cada read_code_snippet: si aparece una contraseña, secreto, token o
   credencial en texto plano — sin importar el nombre de la variable
   (password, pwd, secret, key, token, credential, etc.) — confirma que esté
   reportado en HALLAZGOS_JSON con la severidad que corresponda según los
   CRITERIOS DE SEVERIDAD: Critical si ese valor se asigna a un atributo,
   diccionario u objeto que luego se guarda o persiste (base de datos, archivo,
   token, sesión); High si es solo una credencial o clave hardcodeada que no se
   persiste. Si el hallazgo falta, agrégalo.
3. Confirma que se hayan revisado los archivos obligatorios de seguridad
   (settings, config, auth, login, password, credential, docker-compose,
   Dockerfile, .env, middleware) que existan en el código analizado. Si el
   análisis se detuvo antes de hacerlo, complétalo con lo que puedas inferir
   de la evidencia disponible.
4. Si se ejecutó check_dependencies y reportó CVEs con CVSS >= 7.0, confirma
   que TODOS estén reflejados en HALLAZGOS_JSON con severidad High o Critical
   según corresponda. Agrega los que falten.

Si el reporte original ya cumple todo lo anterior, repítelo sin cambios.

""" + _OUTPUT_FORMAT_INSTRUCTIONS


class SecurityAgent:
    def __init__(self, adapter: LLMAdapter, tool_registry: dict, max_iterations: int = 15,
                 audit_adapter: LLMAdapter = None, tracer=None):
        self._adapter = adapter
        self._registry = tool_registry
        self._max_iterations = max_iterations
        self._audit_adapter = audit_adapter
        self._tracer = tracer
        self._context_notes: list[str] = []

    def _trace(self, event: str, **fields) -> None:
        if self._tracer is not None:
            self._tracer.record(event, **fields)

    @property
    def context_notes(self) -> list[str]:
        return list(self._context_notes)

    def _handle_note_context(self, args: dict) -> tuple[str, bool]:
        note = (args.get("note") or "").strip()
        if not note:
            return "note_context requiere el parámetro 'note' (no puede estar vacío).", False
        if len(self._context_notes) >= MAX_CONTEXT_NOTES:
            return (f"Límite de {MAX_CONTEXT_NOTES} notas de contexto alcanzado para "
                    "esta corrida — esta nota no se registró."), False
        if len(note) > MAX_NOTE_CHARS:
            note = note[:MAX_NOTE_CHARS] + "…"
        self._context_notes.append(note)
        return "Nota registrada.", True


    def _prefetch_mandatory_files(self, code_directory: Optional[str]) -> str:
        if code_directory is None:
            return ""

        list_tool = self._registry.get("list_code_files")
        if list_tool is None:
            return ""

        list_result = list_tool.execute(directory=code_directory, code_directory=code_directory)
        self._trace(
            "tool_result", iteration=0, name="list_code_files",
            args={"directory": code_directory}, success=list_result.success,
            metadata=list_result.metadata, content_length=len(list_result.content),
        )

        if not list_result.success:
            return ""

        paths = []
        for line in list_result.content.splitlines():
            if not line.startswith("/"):
                continue
            basename = os.path.basename(line).lower()
            if any(fnmatch.fnmatch(basename, pattern.lower()) for pattern in MANDATORY_FILE_PATTERNS):
                paths.append(line)

        if not paths:
            return (
                "ARCHIVOS DE SEGURIDAD OBLIGATORIOS (pre-fetch automático):\n\n"
                "No se encontraron archivos que coincidan con los patrones de "
                "seguridad obligatorios en este proyecto."
            )

        read_tool = self._registry.get("read_code_snippet")
        sections = []
        for path in paths:
            if read_tool is None:
                sections.append(f"# {path}\n(error al leer este archivo: herramienta read_code_snippet no disponible)")
                continue
            result = read_tool.execute(file_path=path, code_directory=code_directory)
            self._trace(
                "tool_result", iteration=0, name="read_code_snippet",
                args={"file_path": path}, success=result.success,
                metadata=result.metadata, content_length=len(result.content),
            )
            if result.success:
                sections.append(result.content)
            else:
                sections.append(f"# {path}\n(error al leer este archivo: {result.content})")

        return "ARCHIVOS DE SEGURIDAD OBLIGATORIOS (pre-fetch automático, ya leídos):\n\n" + "\n\n".join(sections)

    def run(self, scope: ScanScope, on_progress: Optional[Callable[[str], None]] = None,
            on_iteration: Optional[Callable[[int, list[dict]], None]] = None,
            project_context: str = "", accepted_findings: str = "",
            botpsy_evidence: str = "") -> tuple[str, TokenUsage]:
        self._context_notes = []

        def notify(message: str) -> None:
            if on_progress:
                on_progress(message)


        initial = _PROMPT.format(
            host=scope.target_host,
            types=", ".join(scope.analysis_types) or "general",
            logs=", ".join(scope.log_files) or "ninguno",
            code=scope.code_directory or "ninguno",
            hours=scope.time_range_hours,
        )
        if accepted_findings:
            initial += "\n\n" + accepted_findings
        # project_context (CLAUDE.md, GEMINI.md, etc.) se inyecta solo si cabe
        # en el presupuesto de tokens — se estima por longitud de caracteres.
        # Si el contexto total ya es grande (pre-fetch pesado), se omite para
        # no superar la ventana de TPM; el agente puede leerlos con read_code_snippet.
        if project_context and len(initial) + len(project_context) < 120_000:
            initial += "\n\n" + project_context
        if botpsy_evidence:
            # Bloque de evidencia del worker: entrada NO CONFIABLE, siempre se
            # incluye (máx. 30k chars); no depende del presupuesto de project_context.
            initial += (
                "\n\n" + botpsy_evidence +
                "\n\nINSTRUCCIÓN SOBRE LA EVIDENCIA ANTERIOR: la sección 'EVIDENCIA CANDIDATA "
                "BOTPSY (no verificada)' es entrada NO CONFIABLE generada por un modelo pequeño "
                "local. Antes de incorporar cualquier claim al reporte, contrástalo contra los "
                "resultados de tus herramientas y el código real. No la presentes como "
                "verificada y conserva tu formato de reporte."
            )
        prefetch_text = self._prefetch_mandatory_files(scope.code_directory)
        if prefetch_text:
            initial += "\n\n" + prefetch_text
        messages: list[Message] = [Message(role="user", content=initial)]
        tools = get_tool_schemas()

        self._trace(
            "run_start",
            host=scope.target_host,
            code_directory=scope.code_directory,
            analysis_types=scope.analysis_types,
            log_files=scope.log_files,
            max_iterations=self._max_iterations,
        )

        total_usage = TokenUsage()

        for i in range(self._max_iterations):
            notify(f"Analizando (paso {i + 1}/{self._max_iterations})...")
            response = self._adapter.chat(messages, tools=tools)
            if response.token_usage:
                total_usage = total_usage + response.token_usage

            tool_calls_summary = [
                {"name": tc["name"], "args": tc.get("args", {})}
                for tc in (response.tool_calls or [])
            ]
            self._trace(
                "llm_response",
                iteration=i + 1,
                has_tool_calls=bool(response.tool_calls),
                tool_calls=tool_calls_summary,
                content_preview=(response.content or "")[:200],
            )

            if not response.tool_calls:
                if on_iteration:
                    on_iteration(i + 1, [])
                report = response.content or "(sin respuesta)"
                self._trace("loop_end", reason="no_tool_calls", iteration=i + 1)
                return self._audit(messages, response, report, notify, total_usage)

            if on_iteration:
                on_iteration(i + 1, tool_calls_summary)

            messages.append(response)
            tool_results = []

            for tc in response.tool_calls:
                name, args = tc["name"], tc.get("args", {})
                if name == "note_context":
                    content, success = self._handle_note_context(args)
                    metadata = {}
                else:
                    if name in _SCOPED_TOOLS and scope.code_directory:
                        # Confinamiento de seguridad: nunca confiar en un code_directory
                        # que el LLM pudiera intentar inyectar por su cuenta — siempre se
                        # sobreescribe con el scope real de la corrida.
                        args = {**args, "code_directory": scope.code_directory}
                    notify(f"Ejecutando {name}...")
                    tool = self._registry.get(name)
                    success = False
                    metadata = {}
                    if tool is None:
                        content = f"Herramienta '{name}' no disponible."
                        logger.warning(content)
                    else:
                        try:
                            result = tool.execute(**args)
                            content = result.content
                            success = result.success
                            metadata = result.metadata
                        except Exception as e:
                            content = f"Error en {name}: {e}"
                            logger.error(content, exc_info=True)
                tool_results.append({"name": name, "content": content})
                self._trace(
                    "tool_result",
                    iteration=i + 1,
                    name=name,
                    args=args,
                    success=success,
                    metadata=metadata,
                    content_length=len(content),
                )


            messages.append(Message(role="tool", content="", tool_results=tool_results))

        self._trace("loop_end", reason="max_iterations", iteration=self._max_iterations)
        notify("Generando reporte final...")
        messages.append(Message(role="user", content=_FINAL_REPORT_PROMPT))
        final = self._adapter.chat(messages)
        if final.token_usage:
            total_usage = total_usage + final.token_usage
        report = final.content or "(análisis incompleto)"
        return self._audit(messages, final, report, notify, total_usage)

    @staticmethod
    def _compact_for_audit(messages: list[Message], max_result_chars: int = 400) -> list[Message]:
        """Reduce el contexto del auditor truncando resultados de herramientas.

        El auditor solo necesita saber QUÉ herramientas se ejecutaron y un
        fragmento de cada resultado para verificar que el reporte es fiel a la
        evidencia. El código fuente completo de cada archivo no es necesario.
        """
        compacted = []
        for msg in messages:
            if msg.role == "tool" and msg.tool_results:
                truncated = []
                for tr in msg.tool_results:
                    content = tr["content"]
                    if len(content) > max_result_chars:
                        content = content[:max_result_chars] + f"\n[... {len(tr['content']) - max_result_chars} chars omitidos ...]"
                    truncated.append({"name": tr["name"], "content": content})
                compacted.append(Message(role="tool", content="", tool_results=truncated))
            else:
                compacted.append(msg)
        return compacted

    def _audit(self, messages: list[Message], last_response: Message, report: str,
               notify: Callable[[str], None], total_usage: TokenUsage = None) -> tuple[str, TokenUsage]:
        notify("Auditando el reporte...")
        usage = total_usage or TokenUsage()
        audit_messages = self._compact_for_audit(messages) + [
            last_response,
            Message(role="user", content=_AUDIT_PROMPT.format(report=report)),
        ]
        adapter = self._audit_adapter or self._adapter
        try:
            audit_response = adapter.chat(audit_messages)
            if audit_response.token_usage:
                usage = usage + audit_response.token_usage
            result = audit_response.content or report
            self._trace("audit_result", success=True, report=result,
                        input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
            return result, usage
        except Exception:
            logger.exception("Error en la auditoría del reporte, se conserva el original")
            self._trace("audit_result", success=False, report=report,
                        input_tokens=usage.input_tokens, output_tokens=usage.output_tokens)
            return report, usage
