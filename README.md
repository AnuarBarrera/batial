# Agente de Ciberseguridad con IA

> Estado actual, reglas de desarrollo, deuda técnica y siguientes pasos: [AGENTS.md](AGENTS.md).

CLI standalone en Python que analiza el estado de seguridad de un servidor Linux, orquesta un loop agéntico con LLM y genera un reporte estructurado de vulnerabilidades — enviado por email al terminar.

---

## Qué hace

El agente recibe un scope de análisis (host, logs, directorio de código), lanza un loop agéntico donde el LLM decide qué herramientas usar y en qué orden, ejecuta cada herramienta localmente y produce un reporte con hallazgos, severidad y recomendaciones concretas.

```
Usuario define scope → LLM decide tools → Tools corren en local → LLM genera diagnóstico → LLM auditor revisa el reporte → Reporte en pantalla + email
```

### Herramientas disponibles

| Tool | Qué hace |
|---|---|
| `scan_ports` | Wrapper de nmap — top 1000 puertos TCP, detecta servicios sensibles expuestos (MySQL, Redis, VNC, etc.) |
| `analyze_logs` | Parsea auth.log, syslog, nginx/apache — detecta brute force SSH, IPs repetidas, errores 5xx |
| `check_dependencies` | Verifica paquetes pip (OSV.dev) y npm (`npm audit`) contra CVEs conocidos, escopado a los manifiestos (`requirements*.txt`, `package.json`) encontrados dentro de `--code-dir` — nunca al entorno del propio escáner |
| `list_code_files` | Lista archivos de código en un directorio (recursivo, excluye .git/node_modules/venv/.superpowers/etc.) |
| `read_code_snippet` | Lee archivos de código fuente (.py, .js, .ts, .go, .sh, .env, .yaml…) y Dockerfile, con los secretos detectados ocultos |
| `check_configs` | Revisa sshd_config, permisos de /etc/passwd y /etc/shadow, estado del firewall (ufw/iptables) |
| `scan_code_security` | Análisis estático determinista con `bandit` — secretos hardcodeados, funciones peligrosas (eval/exec, shell=True), criptografía débil, SQL injection, etc. Marca los hallazgos en archivos no trackeados en git (scratch/gitignorados) |
| `note_context` | El LLM la usa para anotar hechos de arquitectura/entorno descubiertos durante el análisis (Docker vs. microservicios, dev vs. producción) que deberían influir en hallazgos y parches posteriores |

---

## Arquitectura

```
cybersec/
├── cybersec/
│   ├── domain/               # Entidades y contratos (LLMAdapter, BaseTool)
│   ├── application/          # Loop agéntico (SecurityAgent), generador de reportes
│   │                         # y PatchProposer (Fase 2a — propuesta de parche)
│   └── infrastructure/
│       ├── adapters/         # GeminiAdapter, OpenAICompatAdapter, AnthropicVertexAdapter
│       ├── tools/            # Herramientas de análisis
│       └── notifiers/        # MailgunNotifier (email)
├── tests/                    # Pruebas con pytest
├── .env.example
├── requirements.txt
└── pytest.ini
```

**Principio clave:** el agente no conoce el proveedor de LLM — solo habla con `LLMAdapter`. Cambiar de Gemini a Claude o a vLLM propio es cambiar una variable de entorno.

---

## Pre-fetch determinista de archivos de seguridad obligatorios

El loop agéntico le da al LLM control sobre qué herramientas usa y en qué orden — pero eso introduce no-determinismo. En pruebas reales, el modelo ocasionalmente decidía **no** llamar a `read_code_snippet` sobre archivos críticos (autenticación, configuración, credenciales) aunque el prompt lo pidiera explícitamente.

Para eliminar esa discrecionalidad, **antes** de que el LLM reciba su primer turno, `SecurityAgent._prefetch_mandatory_files()` ejecuta determinísticamente `list_code_files` + `read_code_snippet` sobre cualquier archivo del proyecto cuyo nombre coincida con estos patrones:

```python
MANDATORY_FILE_PATTERNS = [
    "*settings*", "*config*",
    "*auth*", "*login*", "*password*", "*credential*",
    "docker-compose*", "Dockerfile*", "*.env*",
    "*middleware*",
]
```

El contenido de esos archivos se inyecta como texto plano al final del prompt inicial: el LLM lo recibe ya leído, sin depender de que decida pedirlo.

---

## Confinamiento de herramientas al scope analizado

El LLM decide los argumentos de cada tool call de forma autónoma dentro del loop agéntico — eso significa que un archivo hostil dentro del código analizado (prompt injection indirecto) podría, en teoría, instruir al modelo a leer archivos fuera de scope o manipular el escaneo de red. El prompt no es un límite de seguridad; estas dos validaciones sí lo son:

- **`read_code_snippet` / `list_code_files`** solo pueden leer/listar rutas dentro de `--code-dir`. `scan_code_security` tampoco sigue enlaces fuera de él. `SecurityAgent` inyecta el directorio de scope en cada llamada — sobrescribiendo cualquier valor que el propio LLM intente pasar — y ambas tools rechazan cualquier ruta que no resuelva dentro de ese directorio.
- **`scan_ports`** valida que `host` sea un hostname/IP/CIDR/IPv6 válido antes de construir el comando de nmap, evitando argument injection (`--script=vuln`, `-oN /ruta/archivo`), y siempre usa el `--host` indicado por quien ejecuta.
- **`scan_ports` y `check_configs`** solo se ejecutan si se pidió ese análisis (`--type network`, `--type config`).

---

## Notas de contexto dinámico

El loop agéntico corre en una sola pasada — no acumula entendimiento del proyecto entre iteraciones más allá de lo que cabe en la ventana de contexto. En la práctica, eso llevó a un caso real de patch incorrecto: un hallazgo de "servicio expuesto en 0.0.0.0" propuso bindear a `127.0.0.1` sin saber que ese servicio corría en un contenedor Docker separado y se llamaba por nombre de servicio, no por localhost — el patch habría roto la comunicación entre contenedores.

`note_context` es una tool que el LLM puede llamar en cualquier momento del análisis para registrar un hecho de arquitectura o entorno que cambiaría una decisión posterior (single-container Docker vs. microservicios, ambiente de desarrollo vs. producción, cómo se comunican los servicios internos). El prompt instruye usarla explícitamente para esto — nunca para hallazgos de seguridad, que van en `HALLAZGOS_JSON`.

- Máximo 15 notas por corrida, 300 caracteres cada una (se trunca si excede).
- Se escriben en `{code-dir}/.cybersec-context.md`, sobrescrito en cada corrida — no se acumulan ni se leen como input de corridas anteriores.
- Las notas de la corrida actual se inyectan automáticamente al prompt de `PatchProposer` cuando se usa `--propose-patches`, para que el parche generado no asuma un contexto incorrecto.

```bash
python3 -m cybersec scan --code-dir /ruta/proyecto --propose-patches
# → Contexto detectado: /ruta/proyecto/.cybersec-context.md
```

---

## Requisitos

- Python 3.10+
- `nmap` instalado en el sistema (`sudo apt install nmap`)
- `pip-audit`, opcional: solo para revisar los paquetes ya instalados cuando no se indica `--code-dir`
- `bandit` para análisis estático de código Python (incluido en `requirements.txt`)

---

## Instalación

```bash
cd cybersec
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Editar .env con tus claves
```

---

## Configuración

Copia `.env.example` a `.env` y completa los valores según el adaptador que quieras usar:

```env
# LLM — Gemini (API directa)
GEMINI_API_KEY=tu_api_key
GEMINI_MODEL=gemini-3.1-flash-lite
GEMINI_AUDIT_MODEL=gemini-3.1-flash-lite

# LLM — Vertex AI (GCP, Gemini o Claude)
GOOGLE_CLOUD_PROJECT=tu-proyecto-gcp
GOOGLE_CLOUD_LOCATION=global
GEMINI_VERTEX_MODEL=gemini-4-neon
GEMINI_VERTEX_AUDIT_MODEL=gemini-4-neon

# LLM — Claude vía Vertex AI
ANTHROPIC_VERTEX_PROJECT=tu-proyecto-gcp
ANTHROPIC_VERTEX_REGION=us-east5
ANTHROPIC_VERTEX_MODEL=claude-sonnet-4-5

# LLM — OpenAI-compatible (vLLM propio, Ollama, Groq, Together, OpenRouter…)
# http:// solo se acepta en este equipo o en la red local; fuera de ahí, https://
OPENAI_COMPAT_BASE_URL=https://openrouter.ai/api
OPENAI_COMPAT_MODEL=meta/muse-ember-1.1
OPENAI_COMPAT_API_KEY=

# Email — Mailgun
MAILGUN_API_KEY=tu_api_key
MAILGUN_DOMAIN=mg.tudominio.com
MAILGUN_SENDER_EMAIL=seguridad@tudominio.com
```

---

## Uso

```bash
# Análisis básico en localhost con Gemini
python3 -m cybersec scan

# Análisis completo con logs y email
python3 -m cybersec scan \
  --host 192.168.1.10 \
  --log /var/log/auth.log \
  --log /var/log/nginx/access.log \
  --type network --type logs --type config --type deps --type code \
  --code-dir /ruta/a/tu/proyecto \
  --email tu@email.com

# Usar Vertex AI (Gemini en GCP)
python3 -m cybersec scan --adapter vertex --model gemini-2.5-pro --location global --host 10.0.0.5

# Usar Claude vía Vertex AI
python3 -m cybersec scan --adapter anthropic-vertex --model claude-sonnet-4-6 --host 10.0.0.5

# Modo verbose: ver qué archivos explora el agente en cada iteración
python3 -m cybersec scan --verbose --adapter vertex --model gemini-2.5-pro \
  --host 192.168.1.10 --code-dir /ruta/proyecto

# Guardar trace JSONL para diagnóstico
python3 -m cybersec scan --trace-dir /tmp/cybersec-traces --host 192.168.1.10

# Fase 2a: generar propuestas de parche además del diagnóstico
python3 -m cybersec scan --code-dir /ruta/proyecto --propose-patches

# API gratuita de Gemini: respeta los límites por minuto del plan
python3 -m cybersec scan --code-dir /ruta/proyecto --max-rpm 15 --max-tpm 250000
```

### Opciones del comando `scan`

| Opción | Default | Descripción |
|---|---|---|
| `--host` | `localhost` | IP o hostname a analizar |
| `--log` | — | Ruta a archivo de log (repetible) |
| `--code-dir` | — | Directorio de código para análisis estático |
| `--type` | todos (`code` solo con `--code-dir`) | `network`, `logs`, `deps`, `code`, `config` (repetible) |
| `--email` | — | Email para recibir el reporte por Mailgun |
| `--adapter` | `gemini` | `gemini`, `vertex`, `anthropic-vertex`, `openai` |
| `--model` | según adapter | Override del modelo configurado en `.env` |
| `--audit-model` | según adapter | Modelo para el paso de auditoría |
| `--location` | según adapter | Región de Vertex AI (`us-central1`, `global`, etc.) |
| `--max-iterations` | `15` | Límite de iteraciones del loop agéntico |
| `--verbose` | off | Muestra herramientas por iteración en lugar de barra de progreso |
| `--trace-dir` | — | Directorio donde guardar un trace JSONL de la corrida |
| `--max-rpm` / `--max-tpm` | — | Peticiones y tokens por minuto de tu plan; si hace falta, espera entre llamadas |
| `--exceptions-file` | — | Archivo `.md` con hallazgos aceptados |
| `--propose-patches` | off | Genera propuestas de parche (Fase 2a) para hallazgos con archivo identificado. Requiere `--code-dir` |
| `--patch-dir` | `~/.local/state/batial/patches/…` | Dónde guardar los `.patch`. Debe estar fuera de `--code-dir` |
| `--validate-patches` | off | Prueba cada parche en un contenedor (Fase 2b). Ver [cybersec/README.md](cybersec/README.md) |

### Modo verbose

Con `--verbose` se muestra en tiempo real qué explora el agente en cada iteración:

```
[1/15] scan_code_security, check_dependencies, list_code_files
[2/15] read_code_snippet(settings.py), read_code_snippet(auth_service.py)
[3/15] read_code_snippet(views.py), read_code_snippet(web_scraper.py)
[4/15] read_code_snippet(pii_handler.py)
[5/15] → sin herramientas — generando reporte
  Auditando el reporte...
```

Útil para entender qué rutas de exploración tomó el agente y en qué punto decidió que tenía suficiente información.

### Hallazgos aceptados formalmente

El agente distingue entre hallazgos que requieren acción y hallazgos que han sido revisados y aceptados conscientemente (deuda técnica, decisiones de arquitectura, limitaciones del MVP). Los aceptados aparecen en el reporte en una sección separada, excluidos de PRÓXIMOS PASOS, y no cuentan en el resumen ejecutivo.

Viven en un archivo Markdown que indicas tú con `--exceptions-file`. Un `.cybersec-exceptions.md` dentro del repositorio analizado se ignora, con aviso: un repo no puede aceptar sus propios hallazgos. Si confías en él, indícalo en esa opción.

```markdown
# ~/.cybersec-host.md  (o cualquier ruta)
## Puerto 8000 expuesto
**Razón:** Servicio de desarrollo interno en red LAN — no accesible desde internet.

## CSP con unsafe-inline y unsafe-eval
**Razón:** Los templates Django usan scripts inline — refactorización pendiente.
```

```bash
python3 -m cybersec scan --exceptions-file ~/.cybersec-host.md ...
```

Escribe cada excepción con su título y su razón. Batial solo da por aceptado un hallazgo si la razón aparece textualmente en una excepción que trate de lo mismo; si no, sigue activo.

En el reporte los hallazgos aceptados aparecen así:

```
HALLAZGOS ACEPTADOS
----------------------------------------
  (Revisados y aprobados formalmente — excluidos de próximos pasos)

  [F003] Puerto 8000 expuesto  [Medium]
  Razón: Servicio de desarrollo en red LAN — no accesible desde internet

  [F004] DNS Rebinding TOCTOU  [Medium]
  Razón: Requiere DNS malicioso con TTL bajo. Aceptado para MVP.
```

### Contexto del proyecto (CLAUDE.md, GEMINI.md, AGENTS.md)

Si el directorio analizado contiene archivos de contexto para agentes de IA (`CLAUDE.md`, `GEMINI.md`, `AGENTS.md`, `memory.md`), el agente los lee durante el análisis para entender la arquitectura del proyecto, decisiones de diseño y deuda técnica conocida. Esto reduce falsos positivos sin configuración adicional — el agente llega informado sobre por qué ciertas cosas son como son.

No requiere ninguna acción: si el archivo existe en `--code-dir`, el agente lo encontrará y lo leerá.

### Resumen de tokens y costo

Al finalizar cada scan se muestra un resumen de tokens consumidos y el costo estimado. Si se especificó `--model`, muestra solo ese modelo; si no, compara todos los modelos soportados:

```
────────────────────────────────────────────────────────────
Tokens utilizados: 258,227 entrada / 5,183 salida (total: 263,410)
Costo estimado por modelo:
  gemini-2.5-flash: $0.0209
  gemini-2.5-pro:   $0.3746
  claude-haiku-4-5: $0.2273
  claude-sonnet-4-6: $0.8524
  claude-opus-4-8:  $4.2621
────────────────────────────────────────────────────────────
```

Útil para comparar el costo-beneficio entre modelos antes de escalar a producción.

### Fase 2a — Propuesta de parche

Con `--propose-patches`, el agente genera además un diff propuesto y una explicación en lenguaje no técnico para cada hallazgo que apunte a un archivo concreto dentro de `--code-dir`. **Nunca aplica nada automáticamente** — solo propone, el humano decide si lo aplica. Con `--validate-patches` (Fase 2b) además lo prueba en un contenedor aislado.

```bash
python3 -m cybersec scan --code-dir /ruta/proyecto --propose-patches
```

- Cada parche se guarda como `.patch` aplicable con `git apply <archivo>` en `--patch-dir`, siempre fuera del proyecto: un parche puede contener el secreto que elimina.
- El reporte incluye una sección `PARCHES PROPUESTOS` con el diff completo, la explicación y la ruta donde se guardó.
- Solo reciben parche los hallazgos con un archivo identificado por el LLM y que no estén formalmente aceptados — hallazgos de red o logs quedan fuera de alcance (Fase 2 no toca infraestructura, solo código).
- Un fallo generando el parche de un hallazgo puntual (archivo no encontrado, respuesta inválida del LLM) nunca afecta a los demás — cada propuesta es independiente.
- Los headers de hunk (`@@ -a,b +c,d @@`) se recalculan de forma determinística a partir del cuerpo real del diff en vez de confiar en el conteo del LLM, que se equivoca con frecuencia en hunks largos — antes de este fix, alrededor de la mitad de los parches generados eran rechazados por `git apply` (`corrupt patch`) pese a que el contenido del cambio era correcto.
- El prompt recibe las notas de [contexto dinámico](#notas-de-contexto-dinámico) de la corrida (arquitectura, ambiente) para no asumir un contexto incorrecto.
- Si el hallazgo es un bump de versión en un manifiesto de dependencias (`requirements.txt`, `package.json`), el prompt instruye revisar el resto del archivo por techos de versión (`<`, `<=`) de otros paquetes que dependan del que se va a subir, para no dejar el manifiesto en un estado no instalable.

```
PARCHES PROPUESTOS
----------------------------------------
  [F001] Almacenamiento de contraseñas en texto plano durante el registro
  Archivo: core/tenant_management/services/auth_service.py
  Guardado en: ~/.local/state/batial/patches/mi-proyecto-1a2b3c4d/F001-almacenamiento-de-contrase-as-en-texto-p.patch

  Explicación: Se modificó el proceso de registro para que la contraseña
  se encripte de forma segura (hash) antes de guardarse...

  --- a/core/tenant_management/services/auth_service.py
  +++ b/core/tenant_management/services/auth_service.py
  @@ -40,7 +41,7 @@
  -                'password': password,
  +                'password': make_password(password),
```

Validado contra proyectos reales: los parches generados aplican limpio con `git apply --check`. La validación automática (tests y re-escaneo) es la Fase 2b.

### Formato del reporte

```
REPORTE DE SEGURIDAD — 2026-06-22 04:13 — 192.168.1.10
════════════════════════════════════════════════════════

RESUMEN EJECUTIVO
  Total hallazgos: 10  (Critical: 0 │ High: 8 │ Medium: 1 │ Low: 1)

HALLAZGOS
  [F001] Subida de Archivos Arbitrarios (Unrestricted File Upload)
  Severidad: High
  Evidencia: En views.py, _update_active_product_images extrae la extensión
             directamente del nombre del archivo sin validarla contra una lista blanca.
  Recomendación: Usar la función _safe_extension existente antes de guardar.

  ...

PRÓXIMOS PASOS
  1. Validar extensiones en todos los puntos de subida de archivos
  2. Agregar @login_required a vistas que exponen datos por job_id
  ...
```

---

## Tests

```bash
cd cybersec
source venv/bin/activate
pytest -v
```

Cubren domain, tools, adapters, agent loop, redacción de secretos, confinamiento, `review`, reporte y parches (Fases 2a y 2b).

---

## Adaptadores LLM

### Gemini (API directa)

Usa la API de Google Gemini con function calling nativo. Requiere `GEMINI_API_KEY`.

### Vertex AI (Gemini en GCP)

Usa Application Default Credentials de GCP. No requiere API key — autentica con `gcloud auth application-default login`. Ideal para producción con créditos GCP.

```bash
python3 -m cybersec scan --adapter vertex --model gemini-2.5-pro --location global
```

### Claude vía Vertex AI

Permite usar modelos Claude (Anthropic) a través de Vertex AI. Requiere aceptar los términos de uso de Anthropic en el Model Garden de GCP.

```bash
python3 -m cybersec scan --adapter anthropic-vertex --model claude-sonnet-4-6
```

### OpenAI-compatible

Apunta a cualquier servidor con endpoint `/v1/chat/completions`: vLLM propio en GCP, Ollama en local, Groq, Together AI, OpenRouter. Requiere `OPENAI_COMPAT_BASE_URL` y `OPENAI_COMPAT_MODEL`; `OPENAI_COMPAT_API_KEY` es opcional (necesaria para backends que la exigen, como OpenRouter).

```bash
# Ejemplo con OpenRouter
OPENAI_COMPAT_BASE_URL=https://openrouter.ai/api
OPENAI_COMPAT_MODEL=meta/muse-ember-1.1
OPENAI_COMPAT_API_KEY=sk-or-...

python3 -m cybersec scan --adapter openai --code-dir /ruta/proyecto
```

`OPENAI_COMPAT_BASE_URL` acepta el `base_url` con o sin el sufijo `/v1` (algunos proveedores lo incluyen en la URL que dan por defecto) — el adapter lo normaliza para no duplicar la ruta.

**Setup en producción:** instancia GCP L4 con vLLM + Qwen2.5-Coder 14B (~$0.70/hr on-demand). Los datos del cliente viajan solo a tu instancia privada.

---

## Roadmap

| Fase | Estado | Descripción |
|---|---|---|
| **Fase 1 — Diagnóstico** | ✅ Completa | CLI que analiza y reporta vulnerabilidades reales |
| **Fase 2a — Propuesta de parche** | ✅ Completa | El agente genera un diff propuesto + explicación por hallazgo; el humano decide si lo aplica |
| **Fase 2b — Sandbox + tests** | ✅ Completa | Aplica el parche en un entorno aislado, corre tests y re-escanea antes de pedir aprobación |
| **Fase 2c — Aplicación autónoma** | Planeada | Aplica el parche solo si los tests pasan, con rollback automático |
| **Fase 3 — Monitoreo** | Planeada | Daemon 24/7 que detecta ataques en tiempo real y envía alertas |

---

## Estado actual

Fase 1 completa y validada en producción contra repositorios reales. El agente encuentra vulnerabilidades reales — confirmado corrigiendo los hallazgos y verificando que eran explotables: IP Spoofing vía X-Forwarded-For, IDOR sin autenticación, XXE en parseo de SVG generado por IA, Unrestricted File Upload, middlewares de rate limiting registrados en código pero no activos en `settings.py`, credenciales GCP montadas en Docker, y más.

Fase 2a (propuesta de parche) completa y validada contra el mismo tipo de proyectos reales: los diffs generados aplican limpio con `git apply --check` de forma consistente, incluyendo casos no triviales como evitar doble-hasheo de contraseñas en Django (`password=None` + asignación directa del hash + `save()`, en vez de volver a hashear un valor que ya venía hasheado). Antes de la Fase 2c hacen falta métricas de precision/recall medidas contra una suite de validación, no solo que el diff aplique.

El explorador corre con `temperature=0.0`/`top_k=1` por defecto (validado empíricamente: reduce la varianza de hallazgos entre corridas frente al muestreo por defecto del modelo, aunque no la elimina del todo — el techo de determinismo real de las APIs de LLM alojadas parece estar ahí).

Los resultados y costos medidos por modelo están en [AGENTS.md](AGENTS.md).

Validado además con un ciclo de auditoría externa: una corrida real con `check_dependencies` sin escopar a `--code-dir` mezcló paquetes npm/pip de otro proyecto del mismo host con los del target — corregido escopando la tool a los manifiestos dentro de `--code-dir`. La corrida siguiente contra el mismo proyecto dio 8/8 hallazgos de dependencias reales (confirmados reconstruyendo la imagen Docker desde cero y corriendo la suite completa del proyecto analizado), sin contaminación cruzada.
