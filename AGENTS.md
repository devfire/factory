# Factory — Agent Architecture & API-First Rules

Factory is an **API-first** automation control plane. Headless callers (CI, webhooks, scripts, SDKs, and the remote CLI) and the embedded Web UI are equal consumers of the control plane. **Never ship a Web-UI-only feature or wire CLI commands directly against backend stores.**

## Project rules
1. When writing or reviewing Rust code, load and apply the relevant `rust-*` skills.
2. Keep new modules ≤ 500 LOC of production code (excluding `#[cfg(test)]` tests, which can move to a child `tests.rs` module when large). Split by domain responsibility rather than arbitrary `part2` helpers, and do not widen private invariant fields to `pub(crate)` solely to hit a line count; when extending an existing >500-LOC file, put new cohesive sub-features in a sibling submodule rather than doing unrelated refactors.
3. Use serena mcp for single threaded edits.

## Non-Negotiable API-First Delivery Order

Whenever you add or modify any user- or operator-facing capability, execute these steps **in order**:

1. **Domain & Shared Application Service (`factory-core`, `factory-store-pg`, `factory_api::services`)**
   - Define domain models and port traits in `crates/factory-core` and PostgreSQL persistence in `crates/factory-store-pg`.
   - Implement tenant scoping, RBAC (`AuthContext`), input validation, idempotency, and domain metrics in `crates/factory-api/src/services/`.
2. **Canonical `/v1/*` HTTP Endpoint & Wire DTOs (`factory-api`)**
   - Add wire request/response DTOs (`#[derive(ToSchema)]`) in `crates/factory-api/src/dto/`.
   - Expose the `#[utoipa::path(...)]` handler in `crates/factory-api/src/handlers/` (or `intake_routes.rs` / `webhook_routes.rs`) and mount it via `OpenApiRouter::routes(routes!(...))`. Raw `axum::Router::route` / `nest` / `fallback` calls are banned by `clippy.toml`.
3. **OpenAPI 3.1 Snapshot, Spectral Lint & Conformance (`api/openapi.yaml`)**
   - Update and verify the checked-in OpenAPI spec:
     ```sh
     UPDATE_OPENAPI=1 cargo test -p factory-api --test contract
     ```
   - Every operation must satisfy `api/spectral.yaml`: non-empty `operationId` and summary/description, documented responses, explicit `/v1/*` `security`, RFC 9457 `application/problem+json` for 4xx/5xx, and no Rustdoc syntax (`[`Foo`]`, `# Errors`, `crate::`) in OpenAPI descriptions.
   - Cover new operations and documented refusal statuses in `crates/factory-api/tests/` (including `conformance_sweep.rs`).
4. **Typed HTTP/SSE Client (`factory_api::client::FactoryClient`)**
   - Add or update the typed method on `FactoryClient` (`crates/factory-api/src/client*.rs`) before touching CLI or UI consumers.
5. **Thin Consumer Surfaces (`factory` CLI & `factory-web`)**
   - **CLI (`crates/factory/src/*_cmds.rs`, `src/login.rs`)**: Call `FactoryClient` and `factory_api::dto` over HTTP/SSE **exclusively**.
   - **Web UI (`crates/factory-web`)**: Call `state.api.<service>()` (`factory_api::services`) with `&AuthContext` and mount routes strictly via `UiRoute::ui_route`.

> **Hard Stop Rule**: If you are working on a CLI subcommand or Web UI page and the `/v1/*` endpoint, wire field, or `FactoryClient` method you need does not exist yet, **stop** and build Steps 1–4 first.

## Crate Boundaries

| Crate | Responsibility | Forbidden Dependencies / Direct Access |
| :--- | :--- | :--- |
| `crates/factory-dsl` | Workflow YAML DSL parser & validator | No DB, no HTTP, no runtime state |
| `crates/factory-core` | Pure domain models, IDs, & abstract `*Store` port traits | No `sqlx`, no `axum`, no concrete adapters |
| `crates/factory-store-pg` | PostgreSQL (`sqlx`) adapter + migrations | Never imported by `factory-api` prod code, `factory-web` prod code, or CLI `*_cmds.rs` |
| `crates/factory-harness` | Sandboxed worker execution (`bwrap`, `seccompiler`, netbridge) | Worker/daemon only; never used by `/v1/*`, `factory-web`, or CLI `*_cmds.rs` |
| `crates/factory-otel` | OTLP trace exporter: token signing, span mapping, pinned HTTPS sending | Worker/daemon only; never used by `/v1/*`, `factory-web`, or CLI `*_cmds.rs` |
| `crates/factory-api` | `/v1/*` OpenAPI router, `services`, wire `dto`, & `FactoryClient` | Decoupled from `sqlx` / `factory-store-pg` in production dependencies |
| `crates/factory-web` | Embedded Askama HTML UI + live HTML-fragment SSE | **Never** access raw `state.api.*_store` fields; **never** add `pub` service methods without a `/v1/*` route; **never** register non-browser JSON API routes |
| `crates/factory` | Binary composition root (`src/ops/`) + HTTP CLI (`src/*_cmds.rs`) | `src/*_cmds.rs` must **never** touch `PgStore`, `sqlx`, `factory-harness`, `ApiState`, `factory_api::services`, or `factory_core::ports` |

## Closed List of Intentional Non-HTTP Exceptions

Do **not** expand this list without explicit user approval:

- **Daemon & Break-Glass Ops (`crates/factory/src/ops/`)**: `factory serve`, `factory worker`, `factory migrate`, `factory dev`, and `factory tenant grant` (offline break-glass DB bootstrap/recovery when no admin session exists).
- **Offline CLI Utilities**: `factory secret-keygen` (generates worker HPKE private keys locally so private keys never touch a server) and `factory validate <file>` without `--remote` (local `factory-dsl` check; `--remote` calls `POST /v1/workflows/validate`).
- **Browser Cookie / OAuth Callback Glue (`crates/factory-web`)**: Paths in `BROWSER_PATHS` (`crates/factory-web/src/lib.rs`) handle browser cookies, CSRF forms, and OAuth redirect callbacks, delegating underlying flow logic to `factory-api` alongside `/v1/*` authorize endpoints.

## Verification Gate Before Finishing Changes

- `cargo clippy --workspace --all-targets -- -W clippy::pedantic -D warnings` (matches `.githooks/pre-commit`; `unsafe_code` is forbidden workspace-wide).
- `cargo test --no-fail-fast -p factory-api --test contract` (verifies `api/openapi.yaml` has zero drift from `utoipa` routes).
- `docker run --rm -v "$PWD:/work:ro" -w /work stoplight/spectral:6.15.0@sha256:b3d5a530f83c4a72df69e682c5ac928bc9821b5ca3c42529e81d926c80fa50ab lint api/openapi.yaml --ruleset api/spectral.yaml --fail-severity=warn` (matches CI `openapi-lint`; required whenever `api/openapi.yaml` or `api/spectral.yaml` changes).
- `cargo fmt --check`
- Run targeted unit, doc, and integration tests for all touched crates.
