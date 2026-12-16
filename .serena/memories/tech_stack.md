# Tech stack

- Rust edition 2024, rust-version 1.89 (host verified 1.97.1), workspace resolver 2, single binary `factory` from crates/factory-cli.
- Release: overflow-checks=true. Workspace lints: unsafe_code=forbid; see `mem:conventions`.
- Async: tokio 1.44 full, tokio-util CancellationToken, async-trait.
- Web/API: axum 0.8, tower 0.5 (limit/load-shed/timeout), tower-http 0.6, utoipa 5 + utoipa-axum (OpenAPI, api/openapi.yaml), reqwest 0.12 rustls (client only).
- DB: sqlx 0.8 postgres+uuid+chrono+json+migrate, runtime-tokio-rustls; PostgreSQL 16-alpine via docker-compose.yml (factory/factory_dev_password/factory, :5432). Bound queries only.
- DSL: serde-saphyr 3.1 YAML (byte-capped MAX+1), serde/serde_json, sha2, hex.
- UI: askama 0.13 auto-escaped, pulldown-cmark 0.13 + ammonia 4 sanitization, strict CSP.
- Security/secrets: secrecy 0.10, subtle 2.6 constant-time compare.
- CLI: clap 4.5 derive+env. Logging/metrics: tracing + tracing-subscriber json/env-filter, metrics 0.24 + prometheus exporter.
- Testing: insta 1.42 json/yaml snapshots, proptest 1.6, wiremock 0.6, tempfile, cargo-fuzz (factory-dsl only).
- Harness: bubblewrap 0.11.1 (/usr/bin/bwrap), omp (/opt/factory/bin/omp inside sandbox) headless YOLO; git worktrees. Docker/sbx dropped (Phase 0 finding).
- All versions pinned centrally in workspace.dependencies; crates use version.workspace=true.
