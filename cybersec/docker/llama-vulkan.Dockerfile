# Imagen llama.cpp (llama-server) con Vulkan, pin a commit 19bc41d.
# Multi-stage: descarga fuentes, compila llama-server, runtime slim.
ARG LLAMA_CPP_COMMIT=19bc41d

FROM debian:bookworm-slim AS builder
ARG LLAMA_CPP_COMMIT

ENV DEBIAN_FRONTEND=noninteractive \
    LLAMA_CPP_COMMIT=${LLAMA_CPP_COMMIT}

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        git \
        curl \
        ca-certificates \
        libvulkan-dev \
        vulkan-tools \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
RUN git clone --depth 1 https://github.com/ggerganov/llama.cpp.git llama.cpp \
    && cd llama.cpp \
    && git checkout "${LLAMA_CPP_COMMIT}"

RUN cd llama.cpp && cmake -S . -B build -G Ninja \
        -DLLAMA_VULKAN=ON \
        -DLLAMA_BUILD_SERVER=ON \
        -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --target llama-server -j"$(nproc)"

FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        libvulkan1 \
        mesa-vulkan-drivers \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/ \
    && mkdir -p /models

WORKDIR /app
COPY --from=builder /workspace/llama.cpp/build/bin/llama-server /usr/local/bin/llama-server

# Usuario no root
RUN useradd -m -u 1000 lfm3 && chown -R lfm3:lfm3 /models /app
USER lfm3

# Healthcheck mediante curl al endpoint interno (sin publicar puerto al host)
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=10 \
    CMD curl -sf http://127.0.0.1:8080/health || exit 1

EXPOSE 8080

ENTRYPOINT ["llama-server"]
CMD ["--host", "0.0.0.0", "--port", "8080", "--ctx-size", "4096", "--temp", "0", "--n-predict", "256", "--jinja", "--reasoning", "off"]
