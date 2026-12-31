# Batial + LFM3 — Docker Compose

Este documento describe cómo levantar y usar el proyecto **Batial + llama.cpp/LFM3**
como un solo proyecto Docker Compose, con LFM3 como router acotado de herramientas.

## Arquitectura

- `lfm3`: servidor llama.cpp con LFM3 (solo red interna Compose, sin puertos publicados)
- `batial`: CLI normal de Batial (sin LFM3)
- `batial-lfm3`: entry service opt-in (profile `lfm3`) que conecta al endpoint interno `lfm3`

Redes:
- `llm_internal` (`internal: true`): entre `batial` y `lfm3`
- `batial_egress`: para Batial hacia OSV, pip/npm y supervisor remoto

## Requisitos

- Docker + Docker Compose v2
- El modelo GGUF de LFM3 montado en `LFM3_MODEL_PATH` (read-only), validado por SHA-256
- (Opcional) Vulkan para aceleración GPU: `/dev/dri/renderD128`

## Levantar los servicios

### Modo CPU (default)

```bash
cd cybersec
docker compose --profile lfm3 -f compose.yaml -f compose.cpu.yaml up -d lfm3
```

### Modo Vulkan (Intel HD Graphics 530)

```bash
cd cybersec
docker compose --profile lfm3 -f compose.yaml -f compose.vulkan.yaml up -d lfm3
```

## Ejecutar un scan

### Sin LFM3 (modo normal)

```bash
docker compose run --rm batial scan --code-dir /workspace/target --type code --type deps
```

### Con OpenRouter (de pago, económico)

En `.env`: `OPENAI_COMPAT_BASE_URL=https://openrouter.ai/api`, `OPENAI_COMPAT_API_KEY` y `OPENAI_COMPAT_MODEL=meta/muse-ember-1.1`.

```bash
python -m cybersec scan --adapter openai --type code --type deps --code-dir ruta/al/proyecto
```

El código analizado sale de tu servidor hacia OpenRouter y el proveedor del modelo. `--model` cambia el modelo solo
en esa corrida. La dirección debe usar `https://`; `http://` solo se acepta en este equipo o en la red local.

### Con LFM3 worker (router acotado de herramientas)

```bash
docker compose --profile lfm3 -f compose.yaml -f compose.cpu.yaml run --rm batial-lfm3 \
  scan --lfm3-worker --type code --type deps \
  --code-dir /workspace/target \
  --trace-dir /workspace/artifacts/traces
```

### Qué decide quien ejecuta

- `--code-dir`: única carpeta que el modelo puede leer o analizar.
- `--log`: únicos logs que se leen. Sin esta opción no se lee ninguno.
- `--host`: único host que se escanea.
- `--exceptions-file`: hallazgos aceptados. El `.cybersec-exceptions.md` de un repo se ignora, con aviso, salvo que lo indiques aquí. Un hallazgo solo se da por aceptado si su razón aparece textualmente en ese archivo.

## Variables de entorno

Ver `cybersec/.env.example`. Las más relevantes:

| Variable | Default | Descripción |
|----------|---------|-------------|
| `LFM3_MODEL_PATH` | `/models/lfm3.gguf` | Ruta del GGUF montado read-only |
| `LFM3_BASE_URL` | `http://lfm3:8080/v1` | Endpoint interno OpenAI-compatible |
| `LFM3_MODEL` | `AtomicChat/LFM3-1.7B-Uncensored-GGUF:AD-Q4_K_M` | ID del modelo |
| `LFM3_MAX_TOKENS` | `256` | Límite de salida para tool calls |
| `CYBERSEC_ARTIFACTS_DIR` | `/workspace/artifacts` | Directorio de salida (fuera del target) |
| `CYBERSEC_TARGET_PATH` | `/workspace/target` | Ruta del target dentro del contenedor |

## Seguridad

- El target se monta read-only (`/workspace/target:ro`)
- Los artifacts, traces y notas de contexto van a `CYBERSEC_ARTIFACTS_DIR`
- LFM3 no publica puertos al host por defecto
- No hay tool de shell, Docker socket, ni acceso a credenciales
- El modelo GGUF nunca se copia al repo ni a la image

## Benchmark

```bash
cd cybersec/benchmarks/lfm3-router
python run.py
```

## Smoke test

```bash
cd cybersec
./scripts/compose-smoke.sh config-only
```

## Revisión por fragmentos: primero todo, después solo los cambios

`cybersec review` revisa el repo completo una vez (línea base) y, cuando esa línea base se cierra, analiza solo los archivos que cambian y los que los importan directamente.

```bash
# 100 % local: escáneres + orden de prioridad con d1-2B
D1_MODEL_PATH=/ruta/d1-2B-Q4_K_M.gguf RENDER_GID=$(getent group render | cut -d: -f3) \
  docker compose -f compose.review.yaml up -d
python -m cybersec review --code-dir /ruta/al/repo --local-url http://127.0.0.1:18099

# Con Gemini 4 Neon por Vertex AI, 40 fragmentos por corrida; repite para continuar
python -m cybersec review --code-dir /ruta/al/repo --local-url http://127.0.0.1:18099 --deep vertex

# Decisiones de una persona
python -m cybersec review-accept --code-dir /ruta/al/repo ID --reason "riesgo asumido"
python -m cybersec review-accept --code-dir /ruta/al/repo ID --reason "falso positivo" --fixed
python -m cybersec review-mark --code-dir /ruta/al/repo app/auth.py --reason "leído a mano"

# Hallazgos y correcciones que no salieron de Batial
python -m cybersec review-add --code-dir /ruta/al/repo app/auth.py:20 --title "..." --severity High --source persona --reason "..."
python -m cybersec review-fix --code-dir /ruta/al/repo ID --by persona --note "qué se cambió" --evidence app/auth.py:25
```

- **Origen:** cada hallazgo guarda quién lo detectó: `bandit`, `secretos`, el modelo grande (con su nombre), `claude` o `persona`. `review-fix` guarda quién lo corrigió, pero no lo cierra: la siguiente corrida con `--deep` envía ese código al modelo grande, que confirma o rechaza la corrección.
- **Fragmentos:** contienen funciones o bloques completos. Una función de más de 12.000 caracteres sí se divide.
- **Dudas:** si al modelo grande le falta código para decidir, Batial busca por nombre esas funciones y quién las usa en otros archivos, y pregunta de nuevo solo por ese fragmento (hasta 2 veces, con un máximo adicional de 12.000 y 24.000 caracteres). Cada intento cuenta para `--max-chunks`. Si sigue la duda, queda para una persona. Si después cambia un archivo usado como contexto, el fragmento se vuelve a revisar.
- **Orden:** primero las correcciones por verificar, después los archivos modificados y al final el resto.
- **Cuándo se cierra la línea base:** cuando cada fragmento fue revisado por el modelo grande o por una persona, no hay archivos fallidos y no quedan hallazgos Medium o superiores abiertos. No garantiza que el código sea seguro.
- **Qué sale del servidor:** nada, salvo con `--deep`. En ese caso salen los fragmentos de la cola, con los secretos detectados ocultos. La detección es por patrones y puede no reconocer alguno.
- **Qué hace d1-2B:** ordena la cola. Un puntaje bajo no da nada por revisado.
- **Avance:** se guarda en `~/.local/state/batial/` (o en `CYBERSEC_ARTIFACTS_DIR/reviews`), nunca dentro del repo. Se puede interrumpir y continuar.
- **Límites:** las dependencias se revisan con `scan --type deps`. La relación entre archivos se detecta por el nombre en los `import`, a un solo nivel. Fuera de Python no hay escáner de código local, solo búsqueda de secretos.

## Validar parches en un contenedor (Fase 2b)

```bash
# Una vez: imagen solo con dependencias (este ejemplo es para el propio Batial)
docker build -f docker/pruebas.Dockerfile -t batial/pruebas:latest .

python -m cybersec scan --adapter vertex --type code --type deps --code-dir . \
  --propose-patches --patch-dir /tmp/parches --validate-patches \
  --sandbox-image batial/pruebas:latest \
  --test-cmd "python -m pytest -q --ignore=tests/test_compose_config.py"
```

Cada parche se aplica a una copia; allí corren las pruebas, sin red, y se repite la herramienta que vio el
hallazgo. El informe muestra la evidencia, el veredicto y el archivo para deshacerlo. **Nada se aplica al
proyecto: lo decides tú.** Se ejecuta en el host, no desde el contenedor de Batial, que no tiene acceso a Docker.

- Re-escaneo automático: Python (bandit) y `requirements*.txt` (OSV). El resto figura como «no se pudo comprobar».
- Un cambio de versión en `requirements*.txt` se prueba con las dependencias que ya trae la imagen, no con las nuevas.
- Si las pruebas ya fallaban sin el parche, el informe lo dice y no lo da por verificado.
- Para aplicar un parche, hazlo desde la raíz del repositorio. Si `--code-dir` era una subcarpeta, indícala:
  `git apply --directory=subcarpeta archivo.patch`.
