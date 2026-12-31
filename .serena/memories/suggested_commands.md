# Suggested commands (Linux)

## Infra / run
- Fresh clone: `git config core.hooksPath .githooks` — enables the pedantic-clippy pre-commit hook (tracked script alone does nothing until this is set).
- `docker compose up -d postgres` — PostgreSQL 16 with healthcheck and `factory_pgdata` volume.
- `export DATABASE_URL="postgres://factory:factory_dev_password@127.0.0.1:5432/factory"`
- `cargo run -p factory -- migrate` — apply embedded migrations; requires `DATABASE_URL`.
- `factory dev`/`serve` require a login provider: `FACTORY_LOCAL_LOGIN=true`, or `FACTORY_GITHUB_CLIENT_ID`/`_SECRET` + allowlist (`FACTORY_ALLOWED_GITHUB_{USER,ORG}_IDS` or `FACTORY_ALLOW_ANY_GITHUB_USER=true`). See `mem:identity`.
- All-in-Docker: `docker compose up` (port 8888, `FACTORY_PORT`; generated local password in `docker compose logs factory`). Bare-metal default bind is 8080.
- `cargo run -p factory -- dev --bind 127.0.0.1:8080` — API + Web UI + worker. Add `--allow-local-repos` only for a trusted local deployment.
- `cargo run -p factory -- serve` and `cargo run -p factory -- worker --concurrency 4 --bwrap-bin /usr/bin/bwrap` — separate active-active roles. Workers need task/LLM/forge credentials; `serve` must not hold forge tokens. Metrics: `curl 127.0.0.1:9464/metrics` (serve/dev), `curl 127.0.0.1:9465/metrics` (worker); a second worker on one host needs its own `--worker-metrics-bind`.
- `FACTORY_OTLP_CA_CERT=""` (as shipped in `docker-compose.yml`) is accepted and treated as unset by `TraceExport::start`; only a non-empty path sets an extra CA file.
- `cargo run -p factory -- secret-keygen --key-id v1` — print HPKE env lines for LLM provider secret sealing; keep the private key worker-only.

## Client
- `export FACTORY_API_URL="http://127.0.0.1:8080"`
- `cargo run -p factory -- login [--local]`, `whoami`, `password`, `user ...`, `tenant use <slug>`, `tenant members ...`, `logout` — device-flow or local session and tenant/user management. Login stores the CLI session at `~/.config/factory/credentials` mode `0600` (bound to the API origin); `FACTORY_CREDENTIALS_FILE` overrides the path. `FACTORY_API_KEY`/`FACTORY_API_KEYS` are not used.
- Saved run: `cargo run -p factory -- run --repo <url> --base-commit <sha> --prompt <p> --workflow <id-or-name> [--workflow-revision N]` (explicit workflow required).
- Inline run: `cargo run -p factory -- run --repo <url> --base-commit <sha> --prompt <p> --workflow-file <yaml>` (workflow name is derived from the YAML `name:` field; optional `--workflow-name` must match it). `--workflow-file` conflicts with `--workflow`; inline runs accept repeatable `--llm-provider-id`. Local repos also require server `--allow-local-repos`.
- `cargo run -p factory -- runs [--watch]`, `status|plan|events <run_id>`, `logs follow <run_id>` (untrusted text is escaped on a terminal; `plan --raw` turns that off); `approve <run_id> --approval-id <id> --comment <text>` / `reject <run_id> --approval-id <id> --feedback <text>` (the id is printed by `plan`). Resumable automation must pass `--idempotency-key` explicitly where supported.
- `cargo run -p factory -- workflow list|get|create|update|delete|archive|revisions|bind-llm|unbind-llm|llm-bindings ...` — manage saved immutable revisions and tenant LLM bindings (`delete` has visible alias `archive`).
- `cargo run -p factory -- work-item create|list|get|watch|priority|cancel|retry ...`, `intake-rule ...`, `schedule ...` — manage work intake backlog, GitHub webhook rules, and recurring schedules.
- `cargo run -p factory -- forge|repo|llm|mcp|skill ...` — GitHub App connections, registered repositories (`run --repository <id>`), LLM providers (`llm connect|relogin`), MCP servers (`mcp connect`), and skills.
- `--base-commit` takes a full SHA; the CLI also resolves refs/`HEAD` (and server-side ref resolution for registered repos).
- `cargo run -p factory -- validate <file.yaml>` — print the canonical SHA-256 locally (`--remote` validates via `/v1/workflows/validate`).
- Examples: `examples/walking-skeleton.yaml`, `examples/plan-review-loop.yaml`, `examples/plan-review-implement.yaml` — harness workflows must declare `default_max_output_bytes`.

## Dev
- Canonical CI lint: `cargo clippy --workspace --all-targets -- -W clippy::pedantic -D warnings`.
- Canonical no-DB CI tests:
```bash
cargo test -p factory-dsl -p factory-core -p factory-harness
cargo test -p factory-web --lib
cargo test -p factory --bin factory
cargo test -p factory-api --test contract
cargo test --workspace --doc
```
- OpenAPI snapshot & conformance: `cargo test -p factory-api --test contract openapi_yaml_snapshot_matches_generated_spec`; regenerate intentionally with `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract`; lint with `api/spectral.yaml` and run `conformance_sweep`.
- CI also runs: browser tests `node --test --test-timeout=60000 'crates/factory-web/tests/browser/*.test.mjs'` (Node 24 + Chrome); omp canary `cargo build -p factory-harness --bin factory-netbridge && cargo test -p factory-harness --features test-support --test omp_mcp_isolation_canary -- --ignored`.
- Full tests: `cargo test --workspace` with real PostgreSQL at `DATABASE_URL`.
- Several API/web integration suites and all PG suites need Postgres. Web suites include `sse_event_driven` and `task_logs_regression` (both `#[sqlx::test]`). DSL snapshot changes use insta; review `.snap.new` diffs rather than accepting blindly. Real omp/bwrap E2Es are ignored by default and need explicit `-- --ignored`. See `mem:task_completion` for scoped suites.
