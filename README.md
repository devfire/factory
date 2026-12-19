# Factory

**Factory** is a durable, PostgreSQL-backed workflow orchestrator for sandboxed autonomous coding agents (`omp`) with human-in-the-loop plan approvals, a REST API, an embedded Web UI, and a CLI.

## Unique & Non-Obvious Details

- **PostgreSQL is the only infrastructure dependency**: No Redis, Kafka, or message broker. Multiple workers can run side by side and safely pick up jobs without stepping on each other. If a worker crashes or freezes, its temporary claim expires so another worker can take over—and the old worker is automatically blocked from overwriting results if it wakes back up. Every step is recorded in an append-only event log, letting both the API and live UI streams pick up right where they left off after a disconnect.
- **Ephemeral Bubblewrap (`bwrap`) sandboxes**: Every agent or verification task runs inside an unprivileged Linux namespace (`--die-with-parent`) with a fresh scratch directory and bounded stdout/stderr/artifact capture. Real LLM API keys never enter the sandbox: the worker runs a Unix-socket-only credential proxy (see [LLM credential proxy](#llm-credential-proxy)) and sandboxed `omp` receives only a per-task ephemeral token.
- **Fail-closed security posture**:
  - The server refuses to start without GitHub OAuth config and a fail-closed login allowlist (numeric GitHub user/org ids, or explicit `FACTORY_ALLOW_ANY_GITHUB_USER=true`); session tokens are verified server-side by SHA-256 hash lookup.
  - Submitter and approval reviewer identities are derived exclusively from the authenticated session (GitHub user)—never trusted from request payloads.
  - Local filesystem paths / `file://` repository URLs are rejected unless `--allow-local-repos` is explicitly enabled.
  - Binds to `127.0.0.1:8080` by default and logs a warning if bound to a non-loopback address without TLS termination.
  - **Tenant-scoped data plane (phases 1–3)**: login is per-user GitHub OAuth with a tenant on every session, and every store query is tenant-scoped (`tenant_id` columns + composite tenant FKs from migration `0010`; cross-tenant ids answer `404`, never `403`). Roles are enforced (phase 3): workflow create/revision/update/archive and membership administration are `owner|admin`-only (`403` otherwise); a run's creator cannot decide its approval gate when another member could review (separation of duties; single-member personal tenants exempt); membership changes and admin session revocations are audited (`tenant_membership_audit_events`, migration `0011`) and readable by tenant admins via `GET /v1/tenants/{tenant_id}/membership-audit`. Tenant admins revoke a member's sessions via `POST /v1/tenants/{tenant_id}/memberships/{user_id}/revoke-sessions` — the re-sync lever: the next login re-syncs GitHub memberships. Worker-wide forge tokens are off by default (set `FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true` only for single-trusted-tenant deployments), and `--allow-local-repos` logs an error-level warning when more than one tenant exists.
- **Server-rendered Web UI**: Run details and approvals work without JavaScript. The dashboard adds interactive workflow maps, search and status filters. Agent-generated Markdown plans are sanitized before display.
- **Canonical, content-addressed workflow DSL**: Workflows are defined in YAML supplied explicitly per run (no built-in default; e.g. `examples/walking-skeleton.yaml` passed via `--workflow-file`), strictly bounded on input size, statically validated, and snapshotted per run with a canonical JSON SHA-256 hash.
- **Compiler-enforced defensive Rust**: Workspace-wide `#![forbid(unsafe_code)]`, `overflow-checks = true` in release builds, and Clippy lints guarding against `unwrap`/`expect`, slice indexing, wildcard enum matches, ignored `Result`s, and lossy casts.

## Architecture

Factory uses a ports-and-adapters (hexagonal) workspace layout so domain logic, storage, sandboxing, and transport stay decoupled:

| Crate | Responsibility |
| --- | --- |
| [`factory-dsl`](crates/factory-dsl) | Workflow YAML AST, bounded parser, static validator, choice evaluator, canonical SHA-256 hashing |
| [`factory-core`](crates/factory-core) | Domain models, strongly typed IDs, `RunStore` / `ArtifactStore` / `HarnessRunner` / `Clock` traits, worker loop & lease heartbeats |
| [`factory-store-pg`](crates/factory-store-pg) | PostgreSQL implementation of `RunStore` & `ArtifactStore`, embedded SQLx migrations, idempotent mutations & fenced transitions |
| [`factory-harness`](crates/factory-harness) | `BubblewrapRunner` (`bwrap` namespace isolation, git checkout, `omp` invocation, bounded artifact I/O) |
| [`factory-api`](crates/factory-api) | Axum REST API (`/v1/...`), OpenAPI (`utoipa`), constant-time Bearer auth, body/concurrency/timeout/load-shedding layers, HTTP client |
| [`factory-web`](crates/factory-web) | Embedded HTML UI (`/ui`) with in-page login + HttpOnly session cookie (Bearer/Basic still accepted), `SanitizedHtml` Markdown rendering, live SSE updates (run list at `/ui/events`, per-run detail stream at `/ui/runs/{run_id}/events`), Prometheus RED & domain metrics (`/metrics`) |
| [`factory`](crates/factory) | Single `factory` binary exposing `dev`, `serve`, `worker`, `migrate`, and client subcommands (`run`, `status`, `plan`, `approve`, `reject`, `events`, `validate`) |

### Operational Highlights
- **Single binary, three runtime roles**: Run `factory dev` locally (HTTP API + Web UI + worker in one process with a shared `CancellationToken` and deadline-bounded drain), or split `factory serve` and `factory worker` replicas in production.
- **Resilience built into the HTTP stack**: Request body limits, per-request timeouts, concurrency limiting with `503` load-shedding, readiness vs. liveness probes (`/health/live`, `/health/ready`), and graceful shutdown draining.
- **Low-cardinality observability**: Structured JSON logs (`tracing`) and Prometheus metrics (`/metrics`) using matched route templates rather than raw paths (`factory_http_requests_total`, `factory_http_request_duration_seconds`, `factory_worker_tasks_total`, `factory_worker_task_active_seconds`, `factory_approvals_total`, `factory_sse_connections_active`).

## Running Locally

### Prerequisites
- **Rust 1.89+** (Edition 2024)
- **Docker** (for PostgreSQL 16 via `docker-compose.yml`) or a local PostgreSQL instance
- **Linux `bwrap` (`/usr/bin/bwrap`) and `omp`** (required by workers to execute agent/verification tasks; override paths with `--bwrap-bin` and `--omp-bin`)

### 1. Start PostgreSQL
```bash
docker compose up -d
export DATABASE_URL="postgres://factory:factory_dev_password@127.0.0.1:5432/factory"
```

### 2. Run Database Migrations
```bash
cargo run -p factory -- migrate
```

> Migrations are immutable once applied: SQLx records a checksum per migration, so changing an applied file fails startup with `migration N was previously applied but has been modified`. Schema changes always go in a new numbered file under `crates/factory-store-pg/migrations/`.
>
> Databases created on 2026-12-18 between `1d12dcd` and the `0008` fix applied an edited `0001` and hit the same error in reverse. Preserve their data by pointing migration 1 back at the original checksum, then re-run `migrate` (migration `0008` is a no-op for them):
> ```sql
> UPDATE _sqlx_migrations
> SET checksum = decode('5267af1ba0292804998c51802293cf22aa7e61501af36b0ff865a201e41c87a46df23691efdc4ac78609441112db7417', 'hex')
> WHERE version = 1;
> ```

### 3. Start the Local Control Plane & Worker
`factory dev` runs the REST API, embedded Web UI, Prometheus `/metrics`, and a worker in one process:
```bash
# GitHub OAuth (required, fail-closed): register a localhost OAuth App with
# callback http://127.0.0.1:8080/auth/github/callback (use the `127.0.0.1`
# literal, not `localhost`: OAuth cookies are host-only, so a callback on a
# different loopback alias than the page you opened loses them and sign-in
# fails; the server redirects `localhost` auth pages to `127.0.0.1` for the
# same reason), then admit yourself by
# numeric GitHub user id (find yours at https://api.github.com/user) or org id.
export FACTORY_GITHUB_CLIENT_ID="your-oauth-app-client-id"
export FACTORY_GITHUB_CLIENT_SECRET="your-oauth-app-client-secret"
export FACTORY_ALLOWED_GITHUB_USER_IDS="12345678"

# LLM keys for `omp_yolo` states must be in this `dev` process's
# environment (not only in a later `factory run` client shell serving a
# separate worker). Loopback `dev` trusts worker-env keys by default,
# so this one export is the whole local setup; set
# FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=false to opt out, or bind a
# per-tenant connection instead (see "LLM credential proxy" below).
export OPENROUTER_API_KEY="your-openrouter-key"

cargo run -p factory -- dev \
  --bind 127.0.0.1:8080 \
  --allow-local-repos
```

> To run the server and worker separately, use `factory serve` and `factory worker` in two terminals.

### 4. Interact via Web UI or CLI

- **Web UI**: Open [http://127.0.0.1:8080/ui](http://127.0.0.1:8080/ui) and sign in with GitHub (OAuth authorization-code + PKCE). Sign-in plants a 12-hour HttpOnly session cookie backed by PostgreSQL (`sessions`, storing only `SHA-256(token)`; sessions survive restarts/non-sticky multi-pod routing, are revoked on logout, and expired rows are pruned by worker maintenance sweeps; login initiation is rate limited per pod at 5 attempts/min). Only allowlisted GitHub users/orgs can log in (fail-closed at startup); note that orgs restricting third-party OAuth Apps only appear after an org admin approves your app.
  - Select a workflow name to see its stages and branch destinations. Each stage shows its latest task status; select a stage to inspect visits or review an approval. Run IDs open the full run inspector.
  - Open **Workflows** (`/ui/workflows`) to browse active saved workflows (versioned as immutable revisions `r1`, `r2`, …; DSL `version` is shown as `schema`), inspect or archive a workflow, or open unregistered inline run snapshots in the embedded zero-build WYSIWYG editor (`/ui/workflows/new`, `/ui/workflows/{id}/edit`).
  - Metrics cover the latest 50 runs. Success rate counts only finished runs. Use **Refresh** to reload the dashboard.
- **Health & Metrics**:
  - `GET /health/live` (liveness)
  - `GET /health/ready` (DB readiness; returns `503` while draining)
  - `GET /metrics` (Prometheus scrape endpoint)
- **Submit and manage a run from the CLI**:
  ```bash
  export FACTORY_API_URL="http://127.0.0.1:8080"
  cargo run -p factory -- login   # device flow; stores ~/.config/factory/credentials (0600)

  # Submit a run against a local repo (requires --allow-local-repos on the server)
  cargo run -p factory -- run \
    --repo /path/to/your/repo \
    --base-commit HEAD \
    --prompt "Add input validation to the config loader" \
    --workflow-name walking-skeleton \
    --workflow-file examples/walking-skeleton.yaml \
    --verify cargo --verify test

  # Inspect status, generated plan, and event log
  cargo run -p factory -- status <RUN_ID>
  cargo run -p factory -- plan <RUN_ID>
  cargo run -p factory -- events <RUN_ID>

  # Manage saved, revisioned workflows
  cargo run -p factory -- workflow create --file examples/walking-skeleton.yaml --description "Default pipeline"
  cargo run -p factory -- workflow list
  cargo run -p factory -- workflow get <WORKFLOW_ID>
  cargo run -p factory -- workflow update <WORKFLOW_ID> --file examples/walking-skeleton.yaml --expected-revision 1

  # Approve or reject a pending plan gate
  cargo run -p factory -- approve <RUN_ID> --comment "Looks good"
  cargo run -p factory -- reject <RUN_ID> --feedback "Please cover empty inputs"
  ```

### Running Tests
```bash
# Unit & doc tests (no DB required)
cargo test -p factory-dsl -p factory-core -p factory-harness -p factory-api -p factory-web
cargo test --workspace --doc

# Full workspace tests (requires PostgreSQL at DATABASE_URL)
cargo test --workspace
```

## LLM credential proxy

Sandboxed `omp` tasks must never possess a real, long-lived LLM API key. Instead, each worker process runs a host-side credential proxy (`crates/factory-harness/src/proxy/`) with no TCP listener of its own — grants are served only on per-task Unix sockets, bridged to a loopback port inside each sandbox, so other same-host processes cannot reach the proxy:

- **Operator setup**: a task needs a credential source in the **worker** process, or it fails closed per task with `no LLM providers are bound for this task`. Two sources, checked per task: (1) **tenant-bound connections** (preferred, multi-tenant): enroll/connect a provider in the Web UI / `/auth/llm/*`, bind it to the workflow with `factory workflow bind-llm <workflow-name> --provider <kind|ref|uuid>` (admin; `unbind-llm`/`llm-bindings` manage it; inline runs instead pass connection ids at submission). Every `omp_yolo.model` must name its provider explicitly as `<provider>/<model>` (`anthropic`, `openai`, `openrouter`, `google`/`gemini`, or `bedrock` — e.g. `openrouter/meta/muse-ember-1.1`, where the full remainder after `openrouter/` is the model id); bare or fuzzy selectors are rejected at validation and again at dispatch, so no task can silently bill whichever connection happens to be bound; run serve with the matching `FACTORY_SECRET_ENCRYPTION_PUBKEY`/`_KEY_ID` (`factory secret-keygen`), and run the worker with `FACTORY_SECRET_DECRYPTION_KEYS` so it can decrypt the bound secret at task start; (2) **deployment-global env keys** (single-trusted-tenant local/dev only): set a real key (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`) in the **worker/dev** process environment — loopback `factory dev` trusts these by default (opt out with `FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=false`); a standalone `factory worker` additionally requires the explicit `FACTORY_GLOBAL_LLM_PROVIDERS_TRUSTED=true` opt-in and otherwise ignores env keys (fail-closed). `factory run` is only a client: keys exported solely in its shell are never seen by a separately-started worker. `factory serve` does not need (and should not be given) LLM keys; keep `serve`/`worker` process separation. Keys are never stored in workflow DSL, the database, prompts, or the sandbox.
- **Per-task tokens**: for each network-enabled `omp` (YOLO) state, the worker mints an ephemeral token bound to the task/run, its provider + model allowlist, the remaining run budget, and the task deadline. The sandbox receives only the proxy base URLs and this token, in a read-only `models.yml` mounted at `~/.omp/agent/models.yml` — never in `bwrap` argv or sandbox env. The token is revoked the moment the task completes, is cancelled, or times out, and expires at the task deadline regardless.
- **Enforcement at the proxy**: requests are forwarded only to fixed provider endpoints (Anthropic, OpenAI, OpenRouter, Google) over an exact (method, path) allowlist — traversal/encoded paths (`..`, `%2f`, `%2e`) and non-allowlisted endpoints (e.g. `/v1/files`, `/v1/organization/*`) are refused, Google's path-carried model segment is strictly validated (streaming only with `alt=sse`), and the model allowlist is checked per request. The proxy strips all inbound credential headers (`Authorization`, `X-Api-Key`, `x-goog-api-key`, `Cookie`, `Proxy-Authorization`, …) before injecting the real key, and never follows upstream redirects, so a real key cannot be carried to another host. Responses are streamed without buffering; upstream errors returned to the sandbox are generic (no URLs/headers echoed). `command` (verify/publish) states receive **no** credential material, even with network enabled.
- **Per-grant caps (v1)**: each token carries hard caps enforced at the proxy — request count (default 512, `--proxy-max-requests` / `FACTORY_PROXY_MAX_REQUESTS`), concurrent in-flight requests (default 8, `--proxy-max-concurrent` / `FACTORY_PROXY_MAX_CONCURRENT`), live task-socket connections + `CONNECT` tunnels (default 32, excess dropped at accept / refused `429`), and an 8 MiB buffered request-body limit. Dropping the task's token guard revokes the token *and* cancels its in-flight upstream requests, response streams (incl. mid-stream SSE), idle socket connections, and `CONNECT` tunnels via a per-grant `CancellationToken`. Admission-time USD refusal at the proxy remains **soft/post-hoc** (it uses spend from completed responses); `omp --max-cost` with the run's `max_cost_usd` stays as a cooperative soft stop so normal runs wrap up gracefully instead of being cut mid-turn.
- **Proxy is the cost source of truth**: the proxy extracts token usage from streamed and non-streamed responses (Anthropic/OpenAI/Google SSE dialects, incl. cache-read/write and reasoning tokens) without buffering bodies, and prices it against a built-in per-model pricing table in `proxy/pricing.rs` — preferring provider-reported USD (`usage.cost`, e.g. OpenRouter) where present. `TaskOutcome.cost_usd` is that proxy-known cost: `omp`'s self-reported stdout cost (spoofable by a compromised agent) may only *raise* the recorded figure, never lower it below the proxy floor. Models missing from the pricing table are a documented temporary gap — their tasks fall back to `omp`'s report (flagged non-authoritative in logs) until the model is priced; the table drifts with provider pricing, so review it when adding models. Spend observed before a timeout/cancel is carried on the harness error and still debited to the attempt and run, so failed retries are not free.
- **Severed sandbox network**: the sandbox *always* runs with `--unshare-net` — no direct egress to arbitrary hosts, cloud metadata endpoints, or other host loopback services. A network-enabled state's only path out is a small bridge (`factory-netbridge`) forwarding its loopback proxy port over a per-task Unix socket to the credential proxy, which serves the provider routes above plus `CONNECT` tunnels to an operator egress allowlist. Set it with `--egress-allowlist` / `FACTORY_EGRESS_ALLOWLIST` on the worker (comma-separated `host[:port]`, `*.suffix` wildcards, default port 443) — e.g. your MCP server endpoints: `FACTORY_EGRESS_ALLOWLIST="mcp.example.com,*.mcp.internal:8443"`. Anything not allowlisted is refused at the proxy; clients ignoring the `HTTP(S)_PROXY` env simply have no route. The bridge (`factory-netbridge`) is PID 1 of the sandbox PID namespace: it installs signal handlers (a namespace init gets no default signal delivery), forwards signals to the task's process group, reaps any child via `waitpid(-1)` so orphaned grandchildren cannot pile up as zombies, forwards at most 32 connections, and exits promptly with the task — killing the process group and dying by the task's own signal when it was signalled, so exit statuses are reported faithfully. The sandbox also sets `NO_PROXY`/`no_proxy=127.0.0.1,localhost` (with `HTTP_PROXY`/`HTTPS_PROXY` and lowercase forms pointing at the bridge port): since `models.yml` base URLs point at that same loopback port, provider calls bypass the proxy env for loopback instead of self-`CONNECT`ing to the bridge. Egress is `CONNECT`-only (plain-HTTP absolute-URI forward-proxy requests are rejected), wildcard entries require the literal dot and at least two suffix labels (`*.example.com`, never `*.com`), and every `CONNECT` target is resolved once on the host and refused if any dialed address is loopback, RFC1918/ULA-private, link-local (incl. cloud metadata), CGNAT, or otherwise non-public — including IPv4-mapped IPv6 forms — with the tunnel then opened to the validated address itself, so DNS rebinding cannot redirect it after the check. Note `command` states that previously relied on general internet (e.g. `cargo` fetching new dependencies, in-sandbox `git push`) now need their endpoints allowlisted, or must run offline against the mounted caches.
- **Output redaction**: captured stdout/stderr and structured output are scrubbed of real provider keys and the ephemeral token before being persisted.
- **Key hygiene**: use one provider key per environment/worker, set a provider-side spend cap and model allowlist on each key, and rotate keys on a schedule (and immediately on suspected compromise: revoke at the provider, restart workers with the new key). A leaked sandbox token is not worth rotating for — it is already expired/revoked and scoped to one task's models and budget.

## Brokered forge access (GitHub + GitLab)

Forge credentials never enter the sandbox — same discipline as the LLM proxy above, but discrete host-side actions instead of a proxy (issue #11, `crates/factory-core/src/forge.rs`, `crates/factory-harness/src/forge.rs`):

- **Operator setup (worker env only)**: the deployment-global broker is **off by default** — forge states fail closed unless `FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED=true` explicitly trusts worker-wide tokens (single-trusted-tenant deployments only; per-tenant forge credentials are a follow-up). When trusted, set a repo/project-scoped, short-lived token per forge host in the **worker** process environment: `FACTORY_FORGE_TOKEN_<HOST>` per host (host uppercased, `-`/`.` → `_`, e.g. `FACTORY_FORGE_TOKEN_GITHUB_COM`); there is no cross-host fallback token, so one forge token is never sent to another forge. `factory serve` must not hold forge credentials. Classic PATs and broad SSH keys are not acceptable in production: use a **GitHub App installation token** (1 h TTL; `contents` read or read+write, `pull_requests` read+write, `metadata` read) or a **GitLab project/group access token** (expiring, `api` + `write_repository`, Developer role minimum for MR creation). Fine-grained PATs with identical single-repo scoping are the documented fallback for dev/self-hosted setups. Tokens are minted/rotated out-of-band; the worker only ever holds the already-scoped token.
- **Allowlist**: `FACTORY_FORGE_HOSTS="host=github|gitlab[:api_base],..."` (e.g. `ghes.example.com=github:https://ghes.example.com/api/v3,gitlab.example.com=gitlab`) adds enterprise/self-managed hosts on top of `github.com`/`gitlab.com`. Hosts outside the allowlist fail closed for brokered operations.
- **Clone/push**: host `git` authenticates via `GIT_ASKPASS` (token only in the host git process env, never argv/URL/`.git/config`); the credential-free `.git/config` assertion still runs before the workspace is bind-mounted, and `repo_url` with embedded credentials is rejected at submission and at clone. Forge tokens join the output-redaction set, so they are scrubbed from captured stdout/stderr/artifacts like proxy secrets.
- **Change requests**: a `git_publish` state with `change_request_base`/`change_request_title`/`change_request_body` (all three together) opens — or reuses, by head branch — a GitHub PR / GitLab MR host-side after the `refs/heads/factory/<run>` branch is published. The URL is recorded as `change_request_url` in the task outcome; the agent never sees the token or the API call.
