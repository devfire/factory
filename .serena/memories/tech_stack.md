# Tech stack

- Rust edition 2024, `rust-version = 1.101.0` (toolchain pinned to `1.101.0` in `rust-toolchain.toml`, used by CI and the Docker image), workspace resolver 2. Package and binary are both `factory`, from `crates/factory` (not `factory-cli`).
- Release: `overflow-checks = true`. Workspace lints forbid unsafe code, deny `print_stdout`, and enforce defensive Rust; see `mem:conventions`.
- Async: tokio 1.44 (`full`), tokio-util `CancellationToken`, async-trait, futures-util.
- Web/API: axum 0.8, tower 0.5 (limit/load-shed/timeout), tower-http 0.6, utoipa 5 + utoipa-axum (`api/openapi.yaml`, linted by `api/spectral.yaml`), reqwest 0.12 with rustls. Hyper 1/hyper-util support the host-side proxy and network bridge.
- DB: sqlx 0.8 with PostgreSQL/UUID/chrono/JSON/migrate and tokio-rustls; PostgreSQL 16-alpine via `docker-compose.yml`. Embedded migrations currently run through `0037`; bound queries only. Real-time fan-out uses PG `LISTEN`/`NOTIFY` on channel `factory_events` (single `PgListener` per process, transactional `pg_notify` + DB triggers on `work_items` and tenant resources) bridged to an in-process `tokio::sync::broadcast` bus (`factory_core::events`); no polling.
- DSL: serde-saphyr 3.1 YAML with byte-capped MAX+1 reads, serde/serde_json, sha2 + hex canonical hashing.
- UI: Askama 0.13 auto-escaping, pulldown-cmark 0.13 + ammonia 4 sanitization, strict CSP, tokio-stream SSE; CSS/JS/SVG served as same-origin assets (`/ui/app.css`, `/ui/dashboard.js`, `/ui/login.js`, `/ui/favicon.svg`), CSP `style-src` includes `'self'`.
- Identity/secrets: GitHub OAuth authorization-code + PKCE and device flow, plus Argon2id local login; session authentication is a SHA-256 hash lookup. Web OAuth-state/CSRF comparisons use local constant-time `tokens_match`; proxy grant digests use subtle 2.6 `ConstantTimeEq`; GitHub webhook signatures use `hmac` 0.12; URL encoding uses `percent-encoding` 2. secrecy 0.10 and HPKE 0.15 + base64/hex protect tenant LLM-provider/MCP secrets.
- CLI: clap 4.5 derive+env. Logging/metrics: tracing + tracing-subscriber JSON/env-filter, metrics 0.24 + Prometheus exporter; no tenant metric labels.
- Harness: external Bubblewrap, `omp`, and `factory-netbridge` executables with configurable host paths (`/usr/bin/bwrap` host default); sandboxed `omp` is mounted at `/opt/factory/bin/omp`. Git worktrees, nix 0.30 + signal-hook 0.3 process handling, per-task Unix-socket credential proxy, and Bedrock STS federation.
- Sandbox hardening: seccompiler 0.5, systemd ≥ 254 user session, git ≥ 2.37. Local passwords: argon2 0.5. `omp` pinned at 19.8.8 (CI and Dockerfile). Two binaries needed: `factory`, `factory-netbridge`; no binary publishing workflow.
- Testing: insta 1.42 JSON/YAML snapshots, proptest 1.6, wiremock 0.6, tempfile 3.19; `factory-dsl/fuzz` is excluded from the workspace.
- Dependency versions are centralized in workspace `dependencies`; member crates use workspace inheritance.
