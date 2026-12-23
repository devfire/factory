# Dark Software Factory — all-in-one image (API + Web UI + worker).
# Build:  docker compose build
# Run:    docker compose up
# syntax=docker/dockerfile:1

# ---- Build the factory + netbridge binaries ------------------------------
FROM rust:1.89-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY api ./api
RUN cargo build --release -p factory -p factory-harness \
    && cp target/release/factory target/release/factory-netbridge /tmp/

# ---- Fetch the pinned omp agent binary ------------------------------------
FROM debian:bookworm-slim AS omp
ARG OMP_VERSION=19.8.8
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && case "$TARGETARCH" in \
         amd64) asset=omp-linux-x64 ;; \
         arm64) asset=omp-linux-arm64 ;; \
         *) echo "unsupported arch: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/can1357/oh-my-pi/releases/download/v${OMP_VERSION}/${asset}" -o /omp \
    && chmod +x /omp

# ---- Runtime ---------------------------------------------------------------
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      bubblewrap git ca-certificates curl jq ripgrep python3 build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash factory \
    && mkdir -p /data && chown factory:factory /data

# Rust toolchain for sandboxed coding tasks (layout expected by
# FACTORY_TOOLCHAIN_DIR: cargo/ + rustup/ side by side under /usr/local).
COPY --from=builder /usr/local/cargo /usr/local/cargo
COPY --from=builder /usr/local/rustup /usr/local/rustup
COPY --from=builder /tmp/factory /tmp/factory-netbridge /usr/local/bin/
COPY --from=omp /omp /home/factory/.local/bin/omp
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && chown -R factory:factory /home/factory/.local

USER factory
WORKDIR /home/factory
# Standalone image default; Compose overrides the derived settings at runtime.
ARG FACTORY_PORT=8888
ENV HOME=/home/factory \
    FACTORY_BIND=0.0.0.0:${FACTORY_PORT} \
    FACTORY_API_URL=http://127.0.0.1:${FACTORY_PORT} \
    FACTORY_PUBLIC_BASE_URL=http://127.0.0.1:${FACTORY_PORT} \
    FACTORY_TOOLCHAIN_DIR=/usr/local
EXPOSE ${FACTORY_PORT}
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["dev"]
