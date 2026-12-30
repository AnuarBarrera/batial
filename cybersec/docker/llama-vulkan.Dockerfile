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
        glslc \
        glslang-tools \
        spirv-headers \
        ninja-build \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
# El builder no alcanza github.com (el host sí). El tarball se descarga fuera
# del repo, se copia al contexto y no se versiona. Corresponde al commit
# 19bc41dbb41e858eebc269b49ccdec1f0d28880c (prefijo 19bc41d).
COPY docker/llama-19bc41d.tar.gz /tmp/llama.tar.gz
RUN mkdir llama.cpp \
    && tar -xzf /tmp/llama.tar.gz -C llama.cpp --strip-components=1 \
    && rm /tmp/llama.tar.gz \
    && test -f llama.cpp/CMakeLists.txt

# Bookworm's Vulkan 1.3.239 headers lack vk::LayerSettingEXT, required by
# llama.cpp 19bc41d. The image ships the CPU backend. compose.vulkan.yaml
# remains the hardware override, but this toolchain cannot produce it.
RUN cd llama.cpp && cmake -S . -B build -G Ninja \
        -DGGML_VULKAN=OFF \
        -DLLAMA_BUILD_SERVER=ON \
        -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --target llama-server -j"$(nproc)"

FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        libvulkan1 \
        libgomp1 \
        mesa-vulkan-drivers \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/ \
    && mkdir -p /models

WORKDIR /app
COPY --from=builder /workspace/llama.cpp/build/bin/ /opt/llama/
ENV PATH=/opt/llama:${PATH} \
    LD_LIBRARY_PATH=/opt/llama

# Usuario no root
RUN useradd -m -u 1000 lfm3 && chown -R lfm3:lfm3 /models /app
USER lfm3

# Healthcheck mediante curl al endpoint interno (sin publicar puerto al host)
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s --retries=10 \
    CMD curl -sf http://127.0.0.1:8080/health || exit 1

EXPOSE 8080

ENTRYPOINT ["llama-server"]
CMD ["--host", "0.0.0.0", "--port", "8080", "--model", "/models/lfm3.gguf", "--ctx-size", "4096", "--temp", "0", "--n-predict", "256", "--jinja", "--reasoning", "off"]
