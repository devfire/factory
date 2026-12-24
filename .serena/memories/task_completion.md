# Task completion gate

Run after the last edit, cheapest covering checks first; use the full CI gate for shared contracts or cross-crate changes.

1. Canonical lint: `cargo clippy --workspace --all-targets -- -D warnings` (`mem:conventions`). Commits also pass `.githooks/pre-commit` (`-W clippy::pedantic -D warnings`, stricter than CI) unless `--no-verify` is used.
2. Run the canonical no-DB CI commands in `mem:suggested_commands`, plus the changed crate's tests and tests of affected callers. Behavior/output changes also require caller assertions to be updated and run.
3. For API specification changes, run `cargo test -p factory-api --test contract openapi_yaml_snapshot_matches_generated_spec`; regenerate `api/openapi.yaml` only intentionally with `UPDATE_OPENAPI=1 cargo test -p factory-api --test contract`.
4. Full `cargo test --workspace` with PostgreSQL at `DATABASE_URL` when persistence, shared ports, identity/tenancy, or cross-crate behavior changed.

## Scoped checks by area
- `factory-core`: `cargo test -p factory-core`; include worker fencing/recovery, DSL execution (`dsl_exec` request/transition, bounded `input_json`), output offload (`worker/output.rs`), failure-report/fix-loop (`worker/failure_report.rs`, `verify_fix_loop_tests.rs`), identity, LLM credential, forge, and event-bus tests touched by the change.
- `factory-store-pg`: `cargo test -p factory-store-pg` needs real Postgres (`docker compose up -d postgres` + `DATABASE_URL`). Suites in `tests/`: `pg_contract`, `pg_reconciliation`, `claim_pg`, `worker_pg`, `identity_pg`, `llm_pg`, `mcp_pg`, `repositories_pg`, `skills_pg`, `queue_stats_pg`, `workflows_pg`. Cover SKIP LOCKED claim races, stale lease fencing, crash → `OutcomeUnknown`, approval races/separation-of-duties, tenant isolation, budgets, and idempotency as applicable.
- `factory-dsl`: `cargo test -p factory-dsl` — unit + proptest + insta; review snapshot diffs and never blindly accept `*.snap.new`.
- `factory-api` / `factory-web`: API suites are `contract`, `resilience`, `security`, `workflows_api`, `llm_api`, `mcp_api`, `repositories_api`, and `skills_api`; several require PostgreSQL. Web integration suites `llm_auth`, `llm_providers_ui`, `tenant_isolation`, `sse_event_driven` (LISTEN/NOTIFY, resync, no dropped final events), and `task_logs_regression` (bounded previews, paginated logs, 64 KiB run-detail bound) use `#[sqlx::test]`; `cargo test -p factory-web --lib` is the no-DB unit suite. Include session/CSRF, XSS/CSP, SSE, and body-limit tests touched by the change.
- Web also has `mcp_ui`; changes to dashboard/editor JS or templates need the browser tests in `mem:suggested_commands`. MCP/omp changes need the isolation canary. `factory/tests`: `login`, `metrics_listener`.
- `factory-harness`: `cargo test -p factory-harness`; real proxy/bwrap/omp E2Es are ignored by default and require their documented explicit `-- --ignored` commands in the Linux `bwrap`/`omp` environment.
- `factory` CLI: `cargo test -p factory`; run client/ops tests for command or output changes.

Every edge case named in the request must be executed after the last edit. No green after the last change = not done. Report unrelated pre-existing failures; do not fix them incidentally.
