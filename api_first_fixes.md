# API-First Governance & Consolidation Plan

## Goal

Enforce **API-first discipline** across the greenfield Dark Software Factory control plane by keeping `utoipa-axum`'s compile-time route-to-spec guarantee (`routes!()`), combining OpenAPI linting, runtime conformance/coverage verification, reverse-direction route guards, and current annotation fixes in Phase 1, then introducing `ControlPlaneService` + `AuthService` before consolidating shadow APIs and moving `factory-web` onto them.

## Locked-In Decisions

1. **Greenfield (no backwards-compat overhead):**
   - No `oasdiff breaking` gate yet (defer until post-1.0 external consumers exist).
   - Use closed `ToSchema` `enum`s wherever the set of values is known today (`TaskResponse.status`, `idempotency_policy`, `ApprovalResponse.status`, `role`, etc.).
   - Delete duplicate `/health/live` and `/health/ready` aliases from `factory-web` and update [README.md](file:///home/igor/Documents/factory/README.md#L35) and [README.md](file:///home/igor/Documents/factory/README.md#L88-L91) to `/healthz` and `/readyz`.
   - Drop old `/auth/logout` and `/auth/tenant/switch` paths cleanly without aliases.
2. **Keep `utoipa` + `utoipa-axum` (no Rust server/DTO codegen):** Retain compile-time route/method registration via `routes!()`. All spec changes are made in Rust `utoipa` annotations/DTOs and regenerated via `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract` (never hand-edited in [api/openapi.yaml](file:///home/igor/Documents/factory/api/openapi.yaml)).
3. **Auth endpoints, rate limiting & state ownership:**
   - `ApiState` ([factory-api/src/lib.rs](file:///home/igor/Documents/factory/crates/factory-api/src/lib.rs#L78-L90)) already holds `identity_store`, `identity_provider`, `allowlist`, and `clock` (and [github.rs](file:///home/igor/Documents/factory/crates/factory-api/src/github.rs) already lives in `factory-api`).
   - Move the full **device-code state machine** (`create_device_code`, `authorize_device_code`, `poll_device_code` — pending / approved / expired / consumed / `slow_down`) plus shared TTL/interval constants and `mint_session_id()` into a transport-free `AuthService` in `factory-api`, and have `factory-web`'s browser `device_approve` handler call `AuthService` so the state machine is never split across crates. Move `LoginRateLimiter` into `factory-api::middleware` (HTTP transport layer, imported by both crates).
   - **Rate limiting:** Mount `POST /auth/device/code` behind `LoginRateLimiter` (5 req/min/IP). Keep `POST /auth/device/token` **unthrottled per IP** (throttled per `device_code` via RFC 8628 `slow_down` so 5s CLI polling is never 429'd). Deliberate choice: `/auth/github` (in `factory-web`) and `/auth/device/code` (in `factory-api`) each have their own independent `LoginRateLimiter` budget.
   - Move Bearer session ops to `POST /v1/auth/logout` and `POST /v1/auth/tenant/switch` inside `v1_router` (`security: [bearer: []]`, RFC 9457 `ProblemDetails`), matching `GET /v1/me`.
   - Keep browser-only OAuth routes (`/auth/github`, `/auth/github/callback`, `/auth/device`, `/auth/device/approve`) and cookie+CSRF UI routes in `factory-web`.
4. **Domain-typed `ControlPlaneService` for shared authorization:** `ControlPlaneService` in `factory-api` accepts `AuthContext` + validated domain inputs and returns **domain types** + `ApiError`, centralizing tenant scoping, role checks, and separation-of-duties (SoD) rules so `/v1/*` and `/ui/*` cannot diverge, while `/v1/*` handlers remain the sole wire-DTO mapping layer.
5. **Browser SSE & domain event stream:** `ControlPlaneService` returns a domain stream (`impl Stream<Item = Result<RunEvent, ApiError>>`) handling polling, cursoring, and session revalidation — keeping Axum `Sse`/`Event` framing and keep-alive strictly in the HTTP layers. `GET /v1/runs/{run_id}/events/stream` uses Bearer auth for CLI/API clients, while `GET /ui/runs/{run_id}/events` stays in `factory-web` for cookie-authenticated browser `EventSource`.

---

## Target Architecture

```mermaid
flowchart TD
    ApiRouter["factory-api OpenApiRouter (/v1/*, /auth/device/*, /healthz, /readyz)"]
    Spec["api/openapi.yaml (Regenerated Snapshot, PR-Reviewed Contract)"]
    Lint["CI: Spectral / Redocly Lint + Reverse Route Guards"]
    ContractTest["CI: assert_conforms + Post-Test Coverage Check (pg)"]
    ApiSvc["factory-api ControlPlaneService & AuthService (Domain Types + Domain Stream)"]
    Client["FactoryClient (typed resilient HTTP client)"]
    WebBff["factory-web (HTML/Cookie+CSRF BFF + Browser SSE Framing)"]
    Cli["factory CLI"]

    ApiRouter --> Spec
    Spec --> Lint
    Spec --> ContractTest
    ApiRouter --> ContractTest
    ApiSvc --> ApiRouter
    ApiSvc --> WebBff
    Client --> Cli
```

---

## Phase 1 — Governance, Conformance Suite, Route Guards & Annotation Drift Fixes (One Green PR, Split Commits)

**Objective:** Land the CI guardrails and fix all current `utoipa` annotation drift together in one green PR, separated into clean commits (commit 1: lint + conformance harness + route guards; commit 2: `utoipa` annotation fixes + regenerated `api/openapi.yaml` so the spec diff is reviewable on its own).

1. **OpenAPI linting in [.github/workflows/ci.yml](file:///home/igor/Documents/factory/.github/workflows/ci.yml):**
   - Add an `openapi-lint` job (Spectral or Redocly) with a checked-in ruleset enforcing: valid OpenAPI 3.1, `application/problem+json` on 4xx/5xx (except RFC 8628 `/auth/device/*`), explicit `security` on every `/v1/*` operation, `operationId` presence, and no leaked Rust doc syntax (`# Errors`, ``[`ApiError`]``).
2. **Runtime conformance helper & post-test coverage check:**
   - Add `assert_conforms(&spec, operation_id, &response)` in `crates/factory-api/tests/` checking: status code is documented for `operation_id`, `Content-Type` matches exactly, documented response headers are present, and JSON body validates against the response schema via `jsonschema`.
   - Have `assert_conforms` write exercised `(operation_id, status)` pairs to a per-process file (`{pid}.jsonl`) under `CONFORMANCE_DIR` (set to `$RUNNER_TEMP/conformance` in CI and cleared before each run so `Swatinem/rust-cache` cannot leak stale records).
   - Add a **separate CI step** after `cargo test --workspace` in the `pg` job (which runs the full suite) that aggregates `$CONFORMANCE_DIR/*.jsonl`, fails if the directory is empty, and fails if any documented `(operation_id, status)` pair in `api/openapi.yaml` was never exercised. Do not run the full-coverage check in `test-nodb`.
   - Define shared middleware responses (`503`, `504`, `413`, `415`) in `components.responses` and configure the coverage checker so middleware-level statuses (`503`, `504`, `413`, `415`) count as covered once exercised on any route.
   - Split the no-DB assertions (`/openapi.yaml`, `/openapi.json`, `404 application/problem+json`, `401`, `400`, `422`, `/healthz`, `/v1/me`, `/v1/workflows/validate`) out of `openapi_problem_details_and_artifact_download_smoke` into a separate no-DB test so they run in `test-nodb`, while keeping the `#[sqlx::test]` PG assertions in `pg`.
3. **Reverse-direction route guards:**
   - Root [clippy.toml](file:///home/igor/Documents/factory/clippy.toml): add `disallowed-methods` using the canonical definition paths for both `axum::routing::Router` (`route`, `route_service`, `nest_service`) and `utoipa_axum::router::OpenApiRouter` (`route`, `route_service`, `nest_service`, which are plain pass-throughs that bypass the OpenAPI spec).
   - Verify the ban actually resolves and fires by introducing a deliberate violation and confirming `cargo clippy --workspace --all-targets -- -D warnings` fails before removing it.
   - `factory-api`: no sanctioned bypass helper, so `OpenApiRouter::routes(routes!(..))` is the only way to add a route.
   - `factory-web`: add one sanctioned `fn ui_route(router, path, method_router)` with `#[expect(clippy::disallowed_methods)]` that `assert!`s `path` is under an allowlisted prefix (`/ui`, `/auth/github`, `/auth/device` GET, `/auth/device/approve`, `/`, `/metrics`, static assets), failing immediately in any router-building test if a shadow route is added. Update existing `factory-web` test routers (e.g., in [factory-web/src/lib.rs](file:///home/igor/Documents/factory/crates/factory-web/src/lib.rs)) to use `ui_route()` rather than adding a module-wide `allow`.
4. **Fix current `utoipa` annotations & regenerate `api/openapi.yaml` (separate commit):**
   - [identity.rs](file:///home/igor/Documents/factory/crates/factory-api/src/handlers/identity.rs): add `security(("bearer" = []))` to `me`, `list_membership_audit`, and `revoke_user_sessions`; add `401` (`ProblemDetails`) to the two tenant admin routes; add `MembershipAuditQuery` (`limit`) to `list_membership_audit`'s `params(...)` and enforce `1..=200`.
   - All handlers: set `content_type = "application/problem+json"` on every `ProblemDetails` response to match [error.rs](file:///home/igor/Documents/factory/crates/factory-api/src/error.rs#L321-L325).
   - [artifacts.rs](file:///home/igor/Documents/factory/crates/factory-api/src/handlers/artifacts.rs#L65-L88): emit `type: string, format: binary` for `application/octet-stream` and document `Content-Security-Policy`.
   - [health.rs](file:///home/igor/Documents/factory/crates/factory-api/src/handlers/health.rs#L44-L53): declare `application/yaml` and `application/json` content types for `/openapi.yaml` and `/openapi.json`.
   - Tighten schemas: closed `ToSchema` enums for known sets (`TaskResponse.status`, `idempotency_policy`, `ApprovalResponse.status`, `role`, etc.); `#[schema(minimum = ..., maximum = ...)]` on query `limit` parameters and length/pattern bounds on request DTOs ([requests.rs](file:///home/igor/Documents/factory/crates/factory-api/src/dto/requests.rs)); clarify `CreateRunApiRequest` saved vs. inline workflow selection; reference shared middleware `503`/`504` responses; set explicit OpenAPI descriptions so `# Errors` / ``[`ApiError`]`` Rust docs do not leak.
   - Regenerate `api/openapi.yaml` via `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract`.

---

## Phase 2 — `ControlPlaneService`, `AuthService` & Shared Authz Test Matrix

**Objective:** Build the domain-typed service layer, unified device-code state machine, domain event stream, and shared authorization test harness *before* adding new `/v1/*` capabilities.

1. **Create `ControlPlaneService` in `factory-api`:**
   - Accepts `AuthContext` + validated domain inputs, returns domain types + `ApiError`.
   - Centralizes tenant scoping, role/admin checks, separation-of-duties (SoD) rules, idempotency handling, and existence-vs-404 semantics for runs, approvals, artifacts, workflows, revisions, and identity admin ops.
   - Exposes a domain event stream (`impl Stream<Item = Result<RunEvent, ApiError>>`) handling polling, cursoring, and periodic session revalidation via an explicit session-revalidation input (`SessionRef` / `revalidate` callback) so Bearer and cookie sessions share one stream with no Axum SSE types.
   - Delegate existing `/v1/*` Axum handlers to `ControlPlaneService`.
2. **Create `AuthService` (transport-free) & `factory-api::middleware::LoginRateLimiter`:**
   - `AuthService` owns the full device-code state machine (`create_device_code`, `authorize_device_code`, `poll_device_code`), session rotation (`switch_tenant`), session revocation (`logout`), shared TTL/interval constants, and `mint_session_id()`.
   - `LoginRateLimiter` lives in `factory-api::middleware` (shared by `factory-api` and `factory-web`).
3. **Shared authz & tenancy test matrix:**
   - Build a reusable test matrix verifying cross-tenant `404`, non-admin `403`, revoked/expired session `401`, and SoD rules against `/v1/*` (ready to run against `/ui/*` in Phase 4).

---

## Phase 3 — Shadow API Consolidation & New `/v1/*` Capabilities (Built on Services)

**Objective:** Move all machine HTTP endpoints into `factory-api`'s `OpenApiRouter` and add the `/v1/*` capabilities currently exclusive to `factory-web`, built directly on `ControlPlaneService` and `AuthService`.

1. **Move machine auth endpoints into `factory-api`:**
   - Register `POST /auth/device/code` behind `LoginRateLimiter` (`security: []`) and `POST /auth/device/token` without IP rate limiting (`security: []`, throttled per `device_code` via `slow_down`), both in `factory-api`'s `OpenApiRouter` with typed RFC 8628 DTOs.
   - Register `POST /v1/auth/logout` (`204`) and `POST /v1/auth/tenant/switch` (`200`, `ProblemDetails`, `security: [bearer: []]`) in `v1_router`.
   - Update [client_auth.rs](file:///home/igor/Documents/factory/crates/factory-api/src/client_auth.rs) to call `/v1/auth/logout` and `/v1/auth/tenant/switch` using typed DTOs (removing raw `serde_json::Value` parsing).
   - Keep browser-only OAuth routes (`/auth/github`, `/auth/github/callback`, `/auth/device`, `/auth/device/approve`) in `factory-web`, with `device_approve` calling `AuthService`.
2. **Add missing `/v1/*` capabilities on `ControlPlaneService` + `FactoryClient`:**
   - **Bearer SSE stream:** `GET /v1/runs/{run_id}/events/stream` (`text/event-stream`, Bearer auth, wrapping `ControlPlaneService`'s domain stream in Axum `Sse`/`Event` framing). Add `FactoryClient::stream_run_events(...)`.
   - **Runs filtered by workflow:** Add optional `workflow_id` query parameter to `GET /v1/runs` (composing with `limit`). Update `FactoryClient::list_runs(limit, workflow_id)`.
   - **Workflow AST ↔ YAML conversion:** Add `POST /v1/workflows/convert` with its own typed request/response schema (distinct from `POST /v1/workflows/validate`). Add `FactoryClient::convert_workflow(...)`.
3. **Remove duplicate health aliases:**
   - Delete `/health/live` and `/health/ready` from [factory-web/src/lib.rs](file:///home/igor/Documents/factory/crates/factory-web/src/lib.rs#L211-L217) and update [README.md](file:///home/igor/Documents/factory/README.md#L35) and [README.md](file:///home/igor/Documents/factory/README.md#L88-L91) to `/healthz` and `/readyz`.
4. **Regenerate `api/openapi.yaml`** and extend Phase 1's conformance tests so the post-test coverage check stays 100% green.

---

## Phase 4 — Move `factory-web` onto `ControlPlaneService` & `AuthService`

**Objective:** Eliminate direct store access and duplicated authz/validation/error logic in `factory-web`.

1. **Delegate all UI handlers to `ControlPlaneService` & `AuthService`:**
   - Replace direct `state.api.run_store`, `state.api.workflow_store`, and `state.api.artifact_store` calls in [ui.rs](file:///home/igor/Documents/factory/crates/factory-web/src/ui.rs), [ui/workflows.rs](file:///home/igor/Documents/factory/crates/factory-web/src/ui/workflows.rs), and [sse.rs](file:///home/igor/Documents/factory/crates/factory-web/src/sse.rs) with `ControlPlaneService` (including wrapping its domain event stream in cookie-auth Axum `Sse` framing for `GET /ui/runs/{run_id}/events`).
   - Have `/ui/workflows/validate` (and UI AST ↔ YAML conversion) call the **same `ControlPlaneService` functions** backing `POST /v1/workflows/validate` and `POST /v1/workflows/convert` (the browser editor continues posting to `/ui/*` with cookies + CSRF; parity comes from sharing the service layer).
   - Remove custom `409` JSON payloads in [ui/workflows.rs](file:///home/igor/Documents/factory/crates/factory-web/src/ui/workflows.rs#L486-L492) and update [workflow-editor.js](file:///home/igor/Documents/factory/crates/factory-web/templates/workflow-editor.js) to handle standard RFC 9457 `ProblemDetails`.
2. **Run the shared authz test matrix against `/ui/*`:**
   - Verify identical tenant-isolation, role, session-revocation, and SoD behavior on both `/v1/*` and `/ui/*`.
3. **Document offline CLI commands ([main.rs](file:///home/igor/Documents/factory/crates/factory/src/main.rs)):**
   - Keep `factory tenant grant` (offline break-glass) and `factory validate` (offline local DSL linter) documented as intentionally offline.

---

## Verification Plan

- **Phase 1:** CI runs OpenAPI lint, snapshot freshness, root `clippy.toml` `disallowed-methods` + `ui_route` prefix guard, `test-nodb` no-DB conformance tests, and `pg` full conformance tests + post-test `$CONFORMANCE_DIR/*.jsonl` coverage step — all green on merge.
- **Phase 2:** `ControlPlaneService`, `AuthService`, domain event stream, and the `/v1/*` authz/tenancy test matrix pass.
- **Phase 3:** End-to-end, `FactoryClient`, and conformance/coverage tests pass for `/auth/device/*` (verifying `/device/token` is not 429'd at 5s polling), `/v1/auth/logout`, `/v1/auth/tenant/switch`, `/v1/runs/{run_id}/events/stream`, `GET /v1/runs?workflow_id=...`, and `POST /v1/workflows/convert`; `/health/live` & `/health/ready` removed and `README.md` updated; `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` green.
- **Phase 4:** `factory-web` has no direct `RunStore`/`WorkflowStore`/`ArtifactStore` calls; `workflow-editor.js` consumes `ProblemDetails`; shared `/v1` + `/ui` authz/tenancy test matrix passes.
