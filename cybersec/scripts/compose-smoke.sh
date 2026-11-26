#!/usr/bin/env bash
# Smoke test de configuración Compose para Batial + LFM3.
#
# Valida:
#   1. docker compose config es válido (Vulkan y CPU)
#   2. El modelo GGUF existe y su SHA-256 coincide con el esperado
#   3. (Opcional) Levanta lfm3 y espera healthcheck si el modelo está presente
#
# Uso:
#   cd cybersec && ./scripts/compose-smoke.sh [vulkan|cpu|config-only]
set -euo pipefail

MODE="${1:-config-only}"
COMPOSE_BASE="compose.yaml"
MODEL_PATH="${LFM3_MODEL_PATH:-/models/lfm3.gguf}"
MODEL_SHA="${LFM3_MODEL_SHA256:-b22df65673b54ed326f18f74826d76f3b65dadc237ffd6306cd52be04544827d}"

echo "=== Smoke test Compose Batial + LFM3 ==="
echo "Modo: ${MODE}"
echo ""

# 1. Validar docker compose config (Vulkan)
echo "[1/4] Validando compose.yaml + compose.vulkan.yaml ..."
docker compose --env-file .env.example -f compose.yaml -f compose.vulkan.yaml config --quiet >/dev/null
echo "  OK: Vulkan profile válido"

# 2. Validar docker compose config (CPU)
echo "[2/4] Validando compose.yaml + compose.cpu.yaml ..."
docker compose --env-file .env.example -f compose.yaml -f compose.cpu.yaml config --quiet >/dev/null
echo "  OK: CPU profile válido"

# 3. Validar modelo GGUF (si existe)
echo "[3/4] Validando modelo GGUF en ${MODEL_PATH} ..."
if [[ -f "${MODEL_PATH}" ]]; then
  ACTUAL_SHA=$(sha256sum "${MODEL_PATH}" | awk '{print $1}')
  if [[ "${ACTUAL_SHA}" == "${MODEL_SHA}" ]]; then
    echo "  OK: SHA-256 coincide (${MODEL_SHA})"
  else
    echo "  ERROR: SHA-256 no coincide"
    echo "    esperado: ${MODEL_SHA}"
    echo "    obtenido: ${ACTUAL_SHA}"
    exit 1
  fi
else
  echo "  AVISO: modelo no encontrado en ${MODEL_PATH} (se omite validación de hash)"
fi

# 4. (Opcional) Levantar lfm3 y esperar healthcheck
if [[ "${MODE}" == "vulkan" || "${MODE}" == "cpu" ]]; then
  OVERRIDE="compose.${MODE}.yaml"
  echo "[4/4] Levantando lfm3 (${MODE}) y esperando healthcheck ..."
  docker compose --profile lfm3 --env-file .env.example \
    -f compose.yaml -f "${OVERRIDE}" up -d lfm3

  # Esperar hasta 3 minutos al healthcheck
  for i in $(seq 1 36); do
    STATUS=$(docker compose --profile lfm3 --env-file .env.example \
      -f compose.yaml -f "${OVERRIDE}" ps --format json lfm3 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); print(d[0].get('State',''))" 2>/dev/null || echo "")
    if [[ "${STATUS}" == "healthy" || "${STATUS}" == "running" ]]; then
      echo "  OK: lfm3 está ${STATUS}"
      break
    fi
    sleep 5
  done

  if [[ "${STATUS}" != "healthy" && "${STATUS}" != "running" ]]; then
    echo "  ERROR: lfm3 no alcanzó estado healthy/running"
    docker compose --profile lfm3 --env-file .env.example \
      -f compose.yaml -f "${OVERRIDE}" logs lfm3 --tail=50
    exit 1
  fi

  echo "  Deteniendo lfm3 ..."
  docker compose --profile lfm3 --env-file .env.example \
    -f compose.yaml -f "${OVERRIDE}" down
fi

echo ""
echo "=== Smoke test completado con éxito ==="
