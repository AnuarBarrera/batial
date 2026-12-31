# Imagen de Batial (CLI Python 3.12) para uso en Docker Compose.
# Soporta tanto el modo normal (batial) como el modo LFM3 worker (batial-lfm3).
FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH="/home/batial/.local/bin:$PATH"

# Herramientas del sistema requeridas por las tools de baseline:
# bandit (scan_code_security), pip-audit/npm audit (check_dependencies),
# nmap (scan_ports), nodejs/npm (deps), certificados CA.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        nodejs \
        npm \
        ca-certificates \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Dependencias Python (fijadas por requirements-lock.txt)
COPY requirements-lock.txt ./
RUN pip install --no-cache-dir -r requirements-lock.txt

# Código de la aplicación. El tarball de llama.cpp solo sirve para la otra imagen.
COPY . /app
RUN rm -f /app/docker/llama-19bc41d.tar.gz

# Usuario no root para ejecutar el CLI
RUN useradd -m -u 1000 batial && chown -R batial:batial /app
USER batial

# Entrypoint por defecto: CLI de Batial
ENTRYPOINT ["python", "-m", "cybersec"]
CMD ["scan"]
