# Suggested commands (Linux)

## Infra / run
- `docker compose up -d postgres` — PG16 (healthcheck pg_isready); volume factory_pgdata.
- `cargo run -p factory-cli -- migrate` — requires DATABASE_URL.
- `cargo run -p factory-cli -- dev` — all-in-one serve+web+worker; env: DATABASE_URL, FACTORY_API_KEYS (principal:token,... fail-closed), FACTORY_BIND (default 127.0.0.1:8080), FACTORY_API_URL/FACTORY_API_KEY for client cmds.
- `cargo run -p factory-cli -- serve` / `worker [--concurrency 4] [--bwrap-bin /usr/bin/bwrap]` — multi-instance roles.
- Client: `factory run --repo <url> --base-commit <sha> --prompt <p> [--workflow-file <yaml>] [--idempotency-key <k>]`, `status|plan|approve|reject|events <run_id>`, `validate <file.yaml>` (prints canonical SHA-256). Resumable CI must pass --idempotency-key explicitly.

## Dev
- `cargo clippy --workspace --all-targets`, `cargo nextest run --workspace --all-features`, `cargo test --workspace --doc` — full gate in `mem:task_completion`.
- PG tests use #[sqlx::test] against real Postgres (DATABASE_URL); DSL: cargo test -p factory-dsl (insta snapshots in crates/factory-dsl/tests/snapshots; never accept .snap.new blindly).
