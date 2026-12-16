# Task completion gate

Run after last edit, cheapest covering checks first; full gate before done:
1. `cargo clippy --workspace --all-targets` — zero warnings (workspace defensive lints, see `mem:conventions`).
2. `cargo nextest run --workspace --all-features`
3. `cargo test --workspace --doc`

## Scoped checks by area
- factory-store-pg changes: #[sqlx::test] suites (crates/factory-store-pg/tests/{pg_contract,worker_pg}.rs) need real Postgres: `docker compose up -d postgres` + DATABASE_URL. Cover fault matrix: SKIP LOCKED claim race, stale lease_epoch fencing, crash→OutcomeUnknown, approval race, budget exhaustion, approval-binding invalidation.
- factory-dsl changes: unit+proptest+insta; review snapshot diffs, do not blindly accept *.snap.new (gitignored).
- factory-api/web changes: handler tests via tower oneshot (XSS/CSP/body-limit/auth), contract + resilience + security suites in crates/factory-api/tests/.
- Behavior/output changes: also run tests of callers, not just the changed crate.

No green after last change = not done. Unrelated pre-existing failure: report, do not fix.
