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

### Con LFM3 worker (router acotado de herramientas)

```bash
docker compose --profile lfm3 -f compose.yaml -f compose.cpu.yaml run --rm batial-lfm3 \
  scan --lfm3-worker --type code --type deps \
  --code-dir /workspace/target \
  --trace-dir /workspace/artifacts/traces
```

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
