# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# Dark Software Factory — all-in-one image (API + Web UI + worker).
# Build:  docker compose build
# Run:    docker compose up
#
# Images are pinned by multi-arch index digest. To update one, take the new
# digest from `docker buildx imagetools inspect <image>:<tag>`.

# ---- Build the factory + netbridge binaries ------------------------------
# rust:bookworm ships some recent compiler, but the actual version is pinned by
# rust-toolchain.toml (copied below, single source of truth — the same 1.101.0
# CI tests). rustup installs that toolchain on first cargo invocation.
FROM rust:bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /src
COPY rust-toolchain.toml ./
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY api ./api
RUN cargo build --release --locked -p factory -p factory-harness \
    && cp target/release/factory target/release/factory-netbridge /tmp/

# ---- Fetch the pinned omp agent binary ------------------------------------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS omp
# Changing the version means changing both checksums below.
ARG OMP_VERSION=19.8.8
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && case "$TARGETARCH" in \
         amd64) asset=omp-linux-x64; sha256=a6a53f1c4f9df12cb8d0b26ab323add15ac4e8fb8e1f1f35edfeb81c00d5608b ;; \
         arm64) asset=omp-linux-arm64; sha256=6aed84be2ba49110eaae078edf0b4a7be1e9a7a77a034b0824ebaabcc88e9163 ;; \
         *) echo "unsupported arch: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && curl -fsSL "https://github.com/can1357/oh-my-pi/releases/download/v${OMP_VERSION}/${asset}" -o /omp \
    && echo "${sha256}  /omp" | sha256sum -c - \
    && chmod +x /omp

# ---- Runtime ---------------------------------------------------------------
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
# openssh-client is present so ssh:// and git@host:path repository URLs can
# be cloned and pushed. Operators using SSH repositories mount their deploy
# key at /home/factory/.ssh/id_ed25519 and known_hosts at
# /home/factory/.ssh/known_hosts (read-only); host-key checking stays on.
RUN apt-get update && apt-get install -y --no-install-recommends \
      bubblewrap git openssh-client ca-certificates curl jq ripgrep python3 build-essential pkg-config \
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
    FACTORY_TOOLCHAIN_DIR=/usr/local \
    FACTORY_GIT_MIRROR_DIR=/data/git-mirrors
EXPOSE ${FACTORY_PORT}
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["dev"]
