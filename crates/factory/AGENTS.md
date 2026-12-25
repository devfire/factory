# `factory` Binary & CLI — Local Agent Rules

`crates/factory` compiles the `factory` binary, which contains **two strictly separated halves** that must never be mixed:

1. **Remote HTTP CLI Subcommands** (`src/*_cmds.rs`, `src/login.rs`, `src/api_args.rs`, `src/credentials.rs`, `src/secret_input.rs`, `src/terminal.rs`)
   - Executed by end users and CI pipelines on remote machines that only have `FACTORY_API_URL` and a stored bearer session token—**never `DATABASE_URL`**.
2. **Server/Worker Composition Root & Break-Glass Ops** (`src/ops/`, `src/git_args.rs`, `src/sandbox_args.rs`)
   - Wires `factory serve`, `factory worker`, `factory migrate`, `factory dev`, and offline break-glass `factory tenant grant`.

## Hard Rules for All CLI Subcommands (`src/*_cmds.rs`, `src/login.rs`)

1. **Strictly Use `FactoryClient` Over HTTP/SSE**
   - Every CLI command (outside `src/ops/*`, offline `secret-keygen`, and offline `validate` without `--remote`) **must** communicate exclusively through `factory_api::client::FactoryClient` and `factory_api::dto` wire types.
   - If `FactoryClient` or `/v1/*` does not yet support the operation, filter, or field you need, **stop editing `crates/factory`** and implement the `/v1/*` route, `api/openapi.yaml` snapshot, and `FactoryClient` method in `crates/factory-api` first.

2. **Forbidden Imports in CLI Modules**
   - Inside `src/*_cmds.rs` and `src/login.rs`, **never** import or reference:
     - `factory_store_pg` or `sqlx`
     - `factory_harness` or `factory_web`
     - `factory_api::ApiState`, `factory_api::services`, or `factory_api::handlers`
     - `factory_core::ports`, `factory_core::intake::*Store`, `factory_core::worker`, or any other backend store/service trait
   - Only pure client-side value parsers/types needed by `FactoryClient` signatures (such as `IdempotencyKey`, `Sha256Hex`, or `CostUsd`) are acceptable until `factory-client` is extracted into its own crate.

3. **No Ad-Hoc HTTP Clients**
   - Never construct a raw `reqwest::Client` in `crates/factory` (outside dev-dependency tests). Every HTTP call belongs on `FactoryClient` in `crates/factory-api/src/client*.rs` against a documented `/v1/*` OpenAPI route.
