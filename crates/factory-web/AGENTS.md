# `factory-web` — Local Agent Rules

`factory-web` is the embedded, server-rendered Askama HTML and live HTML-fragment SSE layer mounted onto the `factory-api` router in-process. It is **not** an independent backend and must never become a home for UI-only business logic or undocumented API endpoints.

## Hard Boundaries

1. **API-First Parity Required (`/v1/*` Before `/ui/*`)**
   - Every capability exposed in `factory-web` (listing, viewing, creating, updating, deleting, triggering, or approving any resource) **must** already exist as a documented `/v1/*` OpenAPI operation in `api/openapi.yaml` and as a method on `factory_api::client::FactoryClient`.
   - If `factory_api::services` or `/v1/*` lacks an operation or field you need for a page or form, **stop editing `factory-web`** and expose it in `crates/factory-api` (`/v1/*` handler + `dto` + `api/openapi.yaml` + `FactoryClient`) first.
   - Never add a "Web-UI-only" `pub` mutation or query method to `factory_api::services` without a corresponding `/v1/*` endpoint.

2. **Never Touch Raw Backend Stores on `ApiState`**
   - `ApiState`'s stores and adapters are private to `factory-api`, so the compiler rejects direct access. Do not add a public field or a getter to get around it.
   - Always invoke `state.api.<service>()` passing `&AuthContext` so RBAC, tenant isolation, input validation, idempotency, and domain metrics cannot diverge between `/v1/*` and `/ui/*`.
   - The one exception is `ApiState::browser_login()`, which hands the identity store, identity provider and allowlist to the login and session handlers (`src/auth.rs`, `src/oauth.rs`). Nothing else may use it.

3. **Route Registration Strictly via `UiRoute::ui_route`**
   - All routes in this crate must be registered with `.ui_route(...)` (`/ui/*` or the explicit `BROWSER_PATHS` allowlist in `src/lib.rs`).
   - Never add `#[allow(clippy::disallowed_methods)]` or `#[expect(clippy::disallowed_methods)]` to call `axum::Router::route`, `nest`, or `fallback`. Programmatic JSON endpoints belong exclusively in `crates/factory-api`.

4. **No Backend Storage or Worker Dependencies**
   - Never add `factory-store-pg`, `sqlx`, or `factory-harness` to `[dependencies]` in `crates/factory-web/Cargo.toml` (`dev-dependencies` for integration tests only).
