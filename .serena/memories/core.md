# Factory — core map

Factory is a durable PostgreSQL-backed workflow orchestrator for sandboxed `omp` coding agents. One `factory` binary exposes server, worker, and CLI roles. PostgreSQL is the only infrastructure dependency; no Redis/Kafka/Temporal/S3. Workers are replaceable: PG atomic claims + lease fencing coordinate active-active execution, and append-only `run_events` feed API/SSE replay.

## Workspace (7 members)
- `crates/factory-dsl` — bounded YAML AST/parser, static validation, Choice evaluation, canonical JSON/SHA-256; shared validators/default constants used by core.
- `crates/factory-core` — domain models/strong IDs, run/artifact/workflow ports, identity, LLM enrollment/provider/HPKE/Bedrock and forge domain modules, DSL execution, worker loop (`worker/{dispatch,lease,outcome,task_exec}`), and test support (`FixedClock`, claimed-task builders, `StubArtifacts`).
- `crates/factory-store-pg` — sqlx PostgreSQL adapter and embedded migrations `0001`–`0012`: exact micro-USD costs, per-run event sequences, runs/tasks/attempts/artifacts/events, saved workflows/immutable revisions, browser/CLI identity and device sessions, tenant scoping/roles, membership audit, HPKE-encrypted LLM connections/bindings/spend ledgers, and lease-fenced transitions/maintenance. Artifacts are PostgreSQL `BYTEA`, capped at 10 MiB.
- `crates/factory-harness` — Bubblewrap sandboxes, Git worktrees, `omp` invocation, bounded output, host-side LLM credential proxy/`factory-netbridge`, GitHub/GitLab forge broker, and Bedrock federation.
- `crates/factory-api` — Axum `/v1` REST API, generated OpenAPI 3.1 (`api/openapi.yaml`), CLI-session Bearer auth, typed HTTP client, GitHub/OpenRouter enrollment, and body/concurrency/timeout/load-shedding middleware.
- `crates/factory-web` — embedded Askama UI (`/ui`) for runs/workflows/approvals/LLM providers, browser/device/LLM OAuth, PG-backed sessions/CSRF/origin security, SSE replay, sanitized Markdown, and Prometheus metrics.
- `crates/factory` — `factory` binary composition root and CLI (`src/main.rs`, `ops.rs`, `client_cmds.rs`, `workflow_cmds.rs`).

## Load-bearing invariants
1. At-least-once execution + fencing: `FOR UPDATE SKIP LOCKED`, monotonic lease epochs, intent persisted before harness launch; stale workers cannot overwrite fenced transitions. Crash recovery can yield `Recovering`/`OutcomeUnknown` for non-idempotent tasks.
2. Immutable inputs/outputs: base commit/input revision → disposable worktree; canonical workflow hash snapshot per run; artifacts content-addressed through `ArtifactStore`.
3. Revisioned workflows: saved workflows have immutable `r1`, `r2`, … revisions; runs reference either a saved `(workflow_id, revision)` or an inline snapshot. Active names are unique per tenant; archiving frees the name.
4. Tenant isolation: authenticated `AuthContext { user_id, tenant_id, role }` is the data-plane boundary; store queries and composite tenant FKs enforce scope; cross-tenant IDs return `NotFound`. See `mem:identity`.
5. Crypto-bound approvals: decisions bind plan artifact/hash, base commit, and workflow hash; reviewer identity comes from the authenticated session, with creator separation-of-duties enforced in the PG store.
6. Finite budgets: transition/agent/repair/cost/time limits are enforced atomically in PG; approval waiting is excluded from active time.
7. Fail-closed sandbox credentials: real LLM/forge secrets stay host-side; sandboxes receive only scoped ephemeral grants and allowlisted egress. See `mem:harness_security`.

## Runtime roles
- `factory dev`: API + Web UI + worker in one process with shared cancellation/drain.
- `factory serve` + N `factory worker`: active-active production roles; `serve` holds OAuth config, workers hold task credentials/private LLM keys.
- API surface: OpenAPI covers `/v1/runs` (detail/events/plan/approvals/artifacts), revisioned `/v1/workflows` plus validation/LLM bindings, `/v1/me`, tenant membership audit/session revocation, and `/v1/llm-providers`. Health/spec routes are `/healthz`, `/readyz`, `/openapi.json`, and `/openapi.yaml`.
- Web surface: `/health/live`, `/health/ready`, `/ui` pages, `/ui/events` and `/ui/runs/{run_id}/events` SSE, and GitHub/device/tenant/LLM routes under `/auth`. `/metrics` is mounted only for loopback binds; metrics use low-cardinality route templates and no tenant labels.

Read next: `mem:identity` for auth/tenancy/LLM connections, `mem:harness_security` for sandbox/proxy/forge boundaries, `mem:conventions` for Rust and persistence rules, `mem:tech_stack` for dependencies, `mem:suggested_commands` for operation, and `mem:task_completion` for verification.
