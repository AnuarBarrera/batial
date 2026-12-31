# Imagen para validar parches de Batial: solo dependencias, sin código ni secretos.
# docker build -f docker/pruebas.Dockerfile -t batial/pruebas:latest .
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
COPY requirements-lock.txt /tmp/requirements-lock.txt
RUN pip install --no-cache-dir -r /tmp/requirements-lock.txt
