# Intro
This is a readme written by a human, for other humans. If you are a machine, you don't need a readme anyway, you can read the [`.serena/`](.serena/) folder for the latest memories.

# What this is
This project moves AI coding off developer laptops and onto a shared server-side production line, essentially turning tickets into pull requests, completely unattended.

Plus, spend caps and approval gates.

# Great, so what?
Glad you asked!

It's hard to predict the future but one emerging narrative of a new way of working goes something like this.

A Product Manager (PM), an engineer, and a designer get together. They sift through the product backlog, they (optionally) sketch and sign off on the proposed design, and start tossing work stories into the factory. Just tagging an issue with `@factory` is all you need, really.

In theory, it should be possible to have the factory work **dozens** of tickets a day. And that's working sequentially.

More details below.

## From an engineer working one ticket to an engineer running many.
Claude Code or Codex or whatever harness make an engineer faster at "producing" code, *while they are sitting there watching the terminal scroll ad nauseam*.

    Six engineers = 6 things moving at once. 
  
With a factory, those same 6 engineers can run dozens of tickets in parallel and spend their own hours on architecture, plan sign-offs, and final PR review.

## From an endless backlog to a PR in minutes.

Feels like half of sprint planning is basically bickering over whether something a customer asked or a new product experiment deserves two days of sprint capacity. 

Great, except when turning a scoped ticket into a real PR costs $0.30 and zero interruptions, you can stop debating "can we? should we?" Jira hypotheticals.

Instead, you kick off a workflow, look at the actual feature (or trash it!), and ship the same day.

Big win.

## From a mystery AI invoice to real unit economics per feature.
Every ticket and workflow run has an exact dollar cost and pass/fail trace attached, with spend ceilings per repo. 

Product and Eng can see what a shipped feature actually cost in tokens. And with evals, you can actually measure whether a new model or workflow tweak improved merge rates or made them worse.

## From security playing whack-a-mole to sandboxes.
Workflows can require a second model (and, when needed, a PM or a tech lead) to approve the written plan *before* any code is touched. 

And because everything runs in network-locked sandboxes with zero raw API keys or GitHub PATs inside, your security lead can actually say yes to running it at company scale.

## From engineers shipping code to other domain experts delivering value.
Since computers were invented only select few could create and deliver valuable software. But what about other extremely knowledgeable people who also want to create something but don't know how? Now they can.

# What this is NOT
- An attempt to replace Claude Code, codex, omp or any of the dozens of coding harnesses.
- An attempt to replace good judgement or knowing *what* to build.
- A "dev team in a box". Real enterprises are way too complex for this.
- The **entire** Product Development Lifecycle in a box. 
- However, this is a significant piece of that puzzle (the SDLC piece).

# Screenshots
Don't have time to run `docker compose up`? No worries, screenshots are below.
## Many runs
A mix of success and failures
![failed_run](<images/workflowrunsmulti.png>)
## Skills menu
![skills](<images/Screenshot From 2026-12-23 21-47-28.png>)
## LLM Providers
![alt text](<images/Screenshot From 2026-12-23 22-42-05.png>)
## Visual workflow designer
![alt text](<images/Screenshot From 2026-12-23 22-49-09.png>)
## New workflow run 
![alt text](images/workflow_run.png)
## Scheduled run 
![alt text](images/schedules.png)
## Traces
![alt text](images/traces.png)

# The "how"
Believe it or not, this wasn't built via, "Claude build me a software factory make no mistakes let me know when done thanks".

Quite a few human-supplied decisions / constraints went into this:

- **Single binary**. Simple to get started, avoids a pile of "cloud native" things which are cool but only ever limit deployments to that specific cloud provider.
- **Rust the right way**. Leans heavily into the Rust compiler-enforced invariants, no unwraps, clippy pedantic, etc.
- **No secrets in sandboxes.** Agents get short-lived, task-scoped proxy tokens.
- **Locked-down sandboxes.** No direct network access and host tools are denied by default.
- **Workflows in YAML.** with retries, review loops and human approvals. Basically, DAGs in YAML.
- **API first.** The UI is a thin layer on top of the APIs, so everything is fully programmable. `/v1` and the Web UI call the same services (`factory_api::services`), so they share tenant scoping, RBAC, input limits and error bodies.
- **NO polling.** Everything is event driven, streaming updates as they happen via `pg_notify` and SSE.
- **MOAR COOL STUFF**. Too numerous to list but *trust me*.

# Quickstart
## Setup

You only need Docker:

```sh
docker compose up
```

The default port is `8888`. Set `FACTORY_PORT` in your shell or `.env` before
running compose to change the bind address, published port, healthcheck, and
CLI API/browser URLs together.

Open <http://127.0.0.1:8888/ui> and sign in with the local account that is
created on first start. Its generated password is printed once in the logs:

```sh
docker compose logs factory | grep -A4 "local login"
# username: admin
# password: <generated — save it, it is not shown again>
```
# Auth
Note: text is below was mostly (but not all) written by an LLM.
## Github
It appears on the login page whenever a GitHub OAuth app is configured, alongside (or instead of) local login.
Under Docker, set `FACTORY_GITHUB_CLIENT_ID`, `FACTORY_GITHUB_CLIENT_SECRET`
and an allowlist (`FACTORY_ALLOWED_GITHUB_USER_IDS=...` or
`FACTORY_ALLOW_ANY_GITHUB_USER=true`) in your shell, registering the OAuth
app callback as `http://127.0.0.1:8888/auth/github/callback`.

No GitHub account or OAuth app is needed for the default local login. 

Worried about a magic quantum AI computer and prefer your own password (or a different username)? 

Set `FACTORY_LOCAL_PASSWORD` / `FACTORY_LOCAL_USERNAME` in your shell before `docker compose up`.

NOTE: changing the password later resets it and signs out every existing session of that user.
While `FACTORY_LOCAL_PASSWORD` is set it wins at every start, so it also undoes a password
changed at runtime: unset it once you manage the password with `factory password`.

To authenticate the CLI from inside the container:

```sh
docker compose exec factory factory login
```

Open the printed `http://127.0.0.1:8888/auth/device` URL, sign in, and enter
its user code. The CLI polls the container's internal API address while
`FACTORY_PUBLIC_BASE_URL` supplies the browser-facing origin. Set
`FACTORY_PORT` to change both consistently, or override
`FACTORY_PUBLIC_BASE_URL` for a separate external origin. The session is
stored inside the container, so run subsequent CLI commands with
`docker compose exec factory factory …`.

## Local accounts and tenant members

No browser needed (CI, SSH):

```sh
factory login --local --username admin      # password prompted, no echo
printf '%s\n' "$PASSWORD" | factory login --local --username ci
```

The password is read from the terminal or stdin, never from the command line.
The session lasts 12 hours; there are no long-lived API tokens, so CI logs in
per job. Over HTTP it is `POST /auth/local/token`, which exists only with local
login enabled and shares its attempt limit (5 per minute per address) with the
browser sign-in.

```sh
factory password                            # change your own (ends all your sessions)
factory user create ci                      # also: list, reset-password, disable, enable
factory tenant members add ci --role member # also: list, set-role, remove
```

Who may do what:

- **Local accounts** (`factory user`, `/v1/local-users`): only the account named
  by `FACTORY_LOCAL_USERNAME` (`admin` by default), the deployment's operator.
  Being admin of a tenant is not enough, because everyone is the owner of their
  own personal tenant. Reset and disable end every session of the account.
  Disabling the only admin of a shared tenant is refused.
- **Members** (`factory tenant members`, `/v1/tenants/{id}/memberships`): admins
  of the active tenant, for existing accounts (`--provider github` takes the
  numeric user id). Only an owner can grant or touch the owner role, and a tenant
  keeps at least one admin and, where it has one, one owner. Only the operator can
  add members to a personal tenant.
- A member added here, or a role set here, stays across GitHub logins. A role
  changed in an organisation tenant still ends when the user leaves the
  organisation; a member added manually does not. A removed member loses their
  sessions in that tenant and is not added back by a later login until granted
  again.

`factory tenant grant` writes to the database directly (needs `DATABASE_URL`).
Keep it for break-glass: the first admin of a tenant such as `legacy`, or
recovery when no admin can sign in. It takes `--github-user-id` or
`--local-username`.

## LLM
You obviously (duh) need an LLM key.

So, either paste `OPENROUTER_API_KEY=...` into your shell before `docker compose up` (SUPER STRONGLY NOT RECOMMENDED!), 
...
or enroll a provider in the UI under **LLM Providers** (SUPER STRONGLY RECOMMENDED!). 

The CLI can start the same browser login (tenant admin, after `factory login`): `factory llm connect openrouter` prints an `authorize_url`, and `factory llm relogin <connection>` renews one. 

Remote MCP servers that use OAuth connect the same way with `factory mcp connect <server>`. 

Over HTTP these are `POST /v1/llm-providers/{kind}/authorize`, `POST /v1/llm-providers/{id}/relogin` and `POST /v1/mcp-servers/{id}/oauth/authorize`. 

Open the URL in a browser signed in to Factory as the same user and tenant; anyone else is refused. If the CLI reaches the server on a different address than your browser does, set `FACTORY_PUBLIC_BASE_URL`.

Everything else (database, encryption keys, the coding agent, sandboxes) is inside the Compose stack and persists in Docker volumes.

# Slooooowstart (advanced)
## Setup
You need Linux, Rust 1.101.0+, Docker, Bubblewrap, a systemd (254+) user session and [`omp`](https://github.com/can1357/oh-my-pi/releases/tag/v19.8.8) 19.8.8 at `~/.local/bin/omp`.

Either use local login (`FACTORY_LOCAL_LOGIN=true`, same auto-provisioned
account as above), or create a [GitHub OAuth app](https://github.com/settings/developers) with device flow enabled and callback URL `http://127.0.0.1:8888/auth/github/callback`.

Start the server, web UI and worker:

```sh
docker compose up -d --wait postgres
cargo build --release

export DATABASE_URL=postgres://factory:factory_dev_password@127.0.0.1:5432/factory
export FACTORY_BIND=127.0.0.1:8888
export FACTORY_PUBLIC_BASE_URL=http://127.0.0.1:8888
export FACTORY_API_URL=http://127.0.0.1:8888
export FACTORY_LOCAL_LOGIN=true # ...or the GitHub OAuth set:
export FACTORY_GITHUB_CLIENT_ID=...
export FACTORY_GITHUB_CLIENT_SECRET=...
export FACTORY_ALLOWED_GITHUB_USER_IDS=...   # gh api user --jq .id
export OPENROUTER_API_KEY=...
# to enroll LLM providers, connect MCP OAuth or export traces with an API key (not needed for
# env-provided keys like OPENROUTER_API_KEY above): generate the HPKE
# secret-sealing keys once and load them. Keep this file private — it
# holds the worker's decryption key; do not commit it.
(umask 077 && ./target/release/factory secret-keygen > secret-keys.env)
set -a; . ./secret-keys.env; set +a
# to push and open PRs: the GitHub App below
export FACTORY_GITHUB_APP_ID=...
export FACTORY_GITHUB_APP_SLUG=...
export FACTORY_GITHUB_APP_PRIVATE_KEY_FILE=/path/to/app.private-key.pem
export FACTORY_GITHUB_APP_CLIENT_ID=...
export FACTORY_GITHUB_APP_CLIENT_SECRET=...

./target/release/factory dev
```
NOTE: instead of `FACTORY_GITHUB_APP_PRIVATE_KEY_FILE`, the key can be
inlined as `FACTORY_GITHUB_APP_PRIVATE_KEY` set to the whole PEM file.
Set only one of the two; setting both is refused at startup. (A `.env`
file is read by Docker Compose only — the binary itself does not load
one, so in this flow export the variable in your shell.)

For workers outside Docker, keep `TMPDIR` on the same filesystem as
`FACTORY_GIT_MIRROR_DIR` (default `$HOME/.cache/factory/git-mirrors`) so task
checkouts hard-link objects from the mirror instead of copying them. Many Linux
distributions mount `/tmp` as `tmpfs`, which both prevents hard links across
filesystems and keeps checkouts in RAM.

## GitHub App

Factory pushes and opens pull requests only through a GitHub App. It mints a
short-lived token for one repository when a task needs it, and stores no forge
token. [Create the App](https://github.com/settings/apps/new) with:

- Callback URL `http://127.0.0.1:8888/auth/forge/github/callback` (use your
  `FACTORY_PUBLIC_BASE_URL` origin if set)
- Setup URL `http://127.0.0.1:8888/auth/forge/github/setup` (same origin), with
  **Redirect on update** checked, so that installing from Factory also connects.
  Leave **Request user authorization (OAuth) during installation** unchecked:
  it disables the setup URL
- Webhook disabled (to start runs from issues, see [GitHub webhooks](#github-webhooks))
- Repository permissions: Contents (read and write), Pull requests (read and write)
- Organization permissions: Members (read), to check that whoever connects an
  organization is one of its admins

Then generate a private key and a client secret, and set the variables above.
`FACTORY_GITHUB_APP_HOST` selects a GitHub Enterprise Server host.

## GitHub webhooks

Optional. With webhooks on, labelling an issue, assigning it or mentioning the
App in a comment queues a run. Only repositories on `github.com` are supported.
Connect the App and register the repository first (see [Run](#run)).

### 1. Expose the webhook path

GitHub must reach `POST /webhooks/github`. Do not expose the rest of the
Compose stack. For example, save this as `Caddyfile`:

```
:8889 {
    handle /webhooks/github {
        reverse_proxy 127.0.0.1:8888
    }
    handle {
        respond 404
    }
}
```

and run each of these in its own terminal (use your `FACTORY_PORT` if changed):

```sh
caddy run --config Caddyfile
cloudflared tunnel --url http://localhost:8889
```

A quick tunnel gets a new URL at each start; use a named tunnel to keep one.

### 2. Set the secret

Generate one with `openssl rand -hex 32`, set it as
`FACTORY_GITHUB_APP_WEBHOOK_SECRET` in your shell or `.env`, and restart the
server (`docker compose up -d`).

### 3. Update the GitHub App

- Webhook: Active, URL `https://<tunnel-host>/webhooks/github`, content type
  `application/json`, and the same secret
- Repository permissions: add Issues (read and write)
- Subscribe to events: Issues and Issue comment

Then accept the new permissions on each installation of the App.

### 4. Link the sender's GitHub identity

An event is acted on only if its sender has signed in to Factory with GitHub,
is a member of the repository's tenant, is allowed to run on the repository and
has write access to it on GitHub. A local account such as `admin` has no GitHub
identity.

Enable [GitHub sign-in](#auth), sign in once with GitHub, then, as an admin of
the repository's tenant, add that account (the operator, for a personal tenant):

```sh
docker compose exec factory factory tenant members add <github-user-id> --provider github --role member
```

`gh api user --jq .id` prints your numeric user id.

### 5. Create an intake rule

```sh
docker compose exec -T factory factory workflow create \
  --file /dev/stdin < examples/plan-review-implement.yaml
docker compose exec factory factory intake-rule create \
  --repository <repository-id> --name label-trigger --label factory \
  --workflow plan-review-implement
```

Instead of `--label`, use `--on-assign` (any assignee) or `--on-mention`
(`@<app-slug>`). `--workflow <id>` picks the workflow to run.

### 6. Test

Label an issue `factory`, then run `docker compose exec factory factory work-item list`.
The App's Advanced page lists recent deliveries. A `200` can still mean the
event was ignored, so check `outcome` in the response body:

| Result | Check |
|---|---|
| `401` | The secret is missing or does not match |
| `ignored_unregistered` | The repository is not registered, or the installation is not connected |
| `ignored_unauthorized` | Step 4 |
| `ignored_unmatched` | No rule matches the label or mention |
| `429` | Per-sender trigger rate limit exceeded; nothing was recorded |
| `503` | GitHub write-permission check unavailable, or the tenant is at its max active work items; nothing was recorded |

GitHub does not retry failed App webhook deliveries by itself. After a
`429` or `503`, redeliver the failed delivery manually from the App's
Advanced page (or the GitHub API) once the limit or capacity issue clears;
until then the trigger creates no work item.

## Trace export

Factory sends finished attempts and runs to OpenTelemetry receivers over
OTLP/HTTP, one trace per run. PostgreSQL stays the source of truth: a receiver
that is slow or down never blocks or fails a run, and what could not be sent is
retried, then kept as a dead letter you can requeue.

Add a destination on the **Trace Export** page, with
`factory trace destinations create --name collector --endpoint https://collector.example.com:4318`,
or with `POST /v1/trace-destinations` (tenant admin).

The name is a slug (lowercase letters, digits, `-` and `_`, at most 64
characters), unique in the tenant and fixed once created. Give each endpoint its
own, such as `langfuse-prod` and `langfuse-staging`.

### Choosing what is sent where

A workflow's traces go only to the destinations it names:

```yaml
trace_destinations: [collector]
```

Omitting the field, or `[]`, sends nothing, so adding a destination affects no
workflow until one names it. Admins create destinations and their credentials;
workflow authors pick them by name. A disabled destination receives nothing.

- Publishing a saved workflow, or submitting an inline run, that names a missing
  destination is rejected.
- A destination named by the latest revision of a saved workflow cannot be
  deleted (`409`). Publish revisions without it, or archive those
  workflows, first.
- A run keeps the names it was created with. If one no longer matches, because
  the run used an older revision or a stored inline workflow, nothing is sent
  for it and the run is unaffected.

### Authentication

A destination authenticates in one of two ways: with a token Factory signs (the
default), or with a credential you supply.

#### API keys

`basic` (username and password) and `headers` (any fixed headers) work with
receivers that issue keys. Set up the [secret-sealing keys](#setup-1)
first: `serve` encrypts the credential with the public key and only a worker
holding `FACTORY_SECRET_DECRYPTION_KEYS` can open it. Values are never returned
by the API, the CLI or the Web UI; only header names are shown.

For Langfuse, the username is the public key and the password the secret key.
The last header makes spans appear without Langfuse's ingestion delay:

```sh
export LANGFUSE_SECRET_KEY=sk-lf-...
factory trace destinations create --name langfuse \
  --endpoint https://cloud.langfuse.com/api/public/otel \
  --basic-username pk-lf-... --basic-password-env LANGFUSE_SECRET_KEY \
  --header x-langfuse-ingestion-version=4
```

For a secret header use `--header-env x-api-key=VARIABLE`. To rotate a key, or
to switch mode, run `update <id>` with the same flags (or `--signed-token`),
then `requeue <id>` if exports were given up on. Keep a decryption key in the
worker's ring while a destination was sealed with it.

#### Signed tokens

Nothing is stored. Each request carries a token valid for five minutes, signed
with a key that exists only in the worker's memory. Receivers verify it with the
public keys at `/.well-known/jwks.json`.

- `FACTORY_OIDC_ISSUER` (on `serve`) is the token's `iss` and where receivers
  fetch the keys. It defaults to `FACTORY_PUBLIC_BASE_URL` and is copied onto a
  destination when it is created.
- Use an [OpenTelemetry Collector](https://opentelemetry.io/docs/collector/)
  (contrib) v0.166.0 or later with its `oidc` extension. Each destination shows
  the configuration to paste. Older Collectors discover keys at startup, so
  Factory must be running when they start.
- A Collector accepts one audience per issuer. Replacing a destination (the
  endpoint cannot be edited) means updating the audience in its Collector.
  Sharing one Collector between destinations takes one `oidc/<name>` extension
  and one receiver for each.

### What is sent

By default only metadata: names, timing, status, error types, tokens and cost.
With **capture content** on, messages and tool input and output are sent too,
after recognised secrets (provider keys, forge tokens, JWTs, bearer headers,
private keys) are removed. No pattern list catches every secret.

Delivery is at least once. A resent span keeps its id; a backend that does not
merge repeated span ids may show duplicates.

### Network

The endpoint must be HTTPS. Redirects and proxies are not followed. On the
worker:

- `FACTORY_OTLP_PRIVATE_ALLOWLIST` lists private-network receivers
  (`host[:port]`, comma separated). Loopback and cloud metadata addresses stay
  blocked.
- `FACTORY_OTLP_CA_CERT` adds a PEM file of certificate authorities.

### Keeping the Langfuse key out of Factory

With signed tokens, a Collector holds the Langfuse key and forwards to
`https://cloud.langfuse.com/api/public/otel` (or your own instance). Create an
API key that expires, with the **Application** preset, which can ingest without
reading your project. [`examples/observability`](examples/observability) runs
Factory, a Collector and Langfuse together.

## Run

In a second terminal, connect the App to your tenant (tenant admin only):

```sh
docker compose exec factory factory login
docker compose exec factory factory forge connect
```

Install the App from `install_url` if you have not, then open `authorize_url` in
a browser signed in to Factory as the same user. It connects every installation
on an account you administer. You can do the same from the Web UI:
**Repositories** → **Install the App**, which connects the installation when
GitHub sends you back, or **Connect GitHub** if it is already installed. **Remove**
deregisters a single repository; **Disconnect** removes a connection and its
repositories. Register a repository and run
plan → review → implement → pull request on it:

NOTE: You'll get back the connection ID - that's important for subsequent stages!

```sh
docker compose exec factory factory forge list                       # connection id
docker compose exec factory factory repo add --connection <id> your-repo
docker compose exec -T factory factory run \
  --repository <repository-id> \
  --base-commit main \
  --prompt "Describe the change you want" \
  --workflow-file /dev/stdin < examples/plan-review-implement.yaml
```

For a registered repository the server resolves `--base-commit` (`HEAD`, a
branch or tag name, `refs/heads/...`, `refs/tags/...` or a full SHA) through the
GitHub App, so your machine needs no access to it. It is
`GET /v1/repositories/{repository_id}/commit?ref=`, open to whoever may start
runs against the repository. Without `--max-cost-usd` a run gets the server's
default budget; a repository ceiling always applies.

`factory repo update --help` lists per-repository settings: environment, budget
ceilings, who may start runs, and whether inline workflows are accepted.
`--repo <url>` still runs against an unregistered repository, with no forge
credential. Such a run is rejected at submission if its workflow opens a pull
request, or publishes to an HTTP(S) URL. GitLab repositories cannot be
connected yet.

Watch it at <http://127.0.0.1:8888/ui>.

## Local repo support
### On the host
On the host, you only need the flag:

```bash
./target/release/factory dev --allow-local-repos
./target/release/factory run --repo /path/to/repo --base-commit HEAD \
  --prompt "..." --workflow-file <workflow.yaml>
```
Done!
### In Docker
Eh... too painful but might (?) work, untested.

Put this in `docker-compose.override.yml`:

```
services:
  factory:
    command: ["dev", "--allow-local-repos"]
    volumes:
      - /path/to/repo:/repos/myrepo:ro
```
Then run `docker compose up -d` and use `--repo /repos/myrepo`.

# CLI

Every `/v1/*` resource can be driven from the CLI (after `factory login`):

```sh
factory runs --limit 20                      # then: status, plan, approve, reject, events
factory artifacts list <run_id>              # also: download <run_id> <artifact_id> -o file
factory logs list <run_id> <task_id>         # also: download ... <log_id> --offset --limit
factory logs follow <run_id>                 # output of running steps, as they write it
factory workflow list                        # also: get, create, update, describe, delete,
                                             # revisions, convert, snapshot, set-llm, set-mcp
factory skill list                           # also: get, create, update, delete, parse
factory llm list                             # also: get, enroll, update, delete, connect, relogin
factory mcp list                             # also: get, create, update, connect, clear-oauth, delete
factory forge list                           # also: connect, disconnect
factory repo list --limit 50                 # also: add, get, update, remove, resolve
factory tenant audit                         # also: revoke-sessions, members, use
```

Three commands are offline on purpose: `factory validate` (this binary's
workflow DSL; `--remote` asks the server instead), `factory secret-keygen` (the
private key never reaches a server) and `factory tenant grant` (writes to the
database for bootstrap and recovery; it has no API equivalent).

# Following a run

`factory events <run_id> --follow` prints events as they happen, one JSON object
per line, until the run finishes. It uses
`GET /v1/runs/{run_id}/events/stream` (Server-Sent Events; resume with
`Last-Event-ID` or `?after_seq=`). Open streams share the caps of the Web UI's
live views (8 per session, 32 per tenant, 128 in total), and end when the
session ends.

`factory logs follow <run_id>` prints what a run's steps write while they work,
from `GET /v1/runs/{run_id}/output/stream`; the run page shows the same under
"Live output". For an agent step that is the model's text, the tools it runs and
any errors. It is redacted like stored output, and only the newest part (at
most 256 KiB per attempt, less if the step's output limit is smaller) is kept,
until a few minutes after the step ends. A step's complete output is in its logs.

Lists can be followed the same way. Each `snapshot` event
carries the whole current state, so a reconnect needs no cursor:

| CLI | Endpoint |
| --- | --- |
| `factory runs --watch` | `GET /v1/runs/events/stream` |
| `factory work-item watch` | `GET /v1/work-items/events/stream` |
| `factory work-item watch <id>` | `GET /v1/work-items/{id}/events/stream` |
| `factory workflow list --watch` | `GET /v1/workflows/events/stream` |
| `factory schedule list --watch` | `GET /v1/schedules/events/stream` |
| `factory repo list --watch` | `GET /v1/repositories/events/stream` |
| `factory forge list --watch` | `GET /v1/forge/connections/events/stream` |
| `factory llm list --watch` | `GET /v1/llm-providers/events/stream` |
| `factory mcp list --watch` | `GET /v1/mcp-servers/events/stream` |
| `factory skill list --watch` | `GET /v1/skills/events/stream` |

Updates are driven by PostgreSQL notifications; nothing re-reads on a timer.
Something that changes only with time, such as a provider credential expiring,
shows at the next change or reload.

# Changing the API

`api/openapi.yaml` is the contract, generated from the handler annotations; CI
keeps the server and the document in step.

```sh
# Regenerate after changing a route, DTO or annotation.
UPDATE_OPENAPI=1 cargo test -p factory-api --test contract

# Lint it (rules: api/spectral.yaml).
docker run --rm -v "$PWD:/work:ro" -w /work \
  stoplight/spectral:6.15.0@sha256:b3d5a530f83c4a72df69e682c5ac928bc9821b5ca3c42529e81d926c80fa50ab \
  lint api/openapi.yaml --ruleset api/spectral.yaml --fail-severity=warn

# Check responses against the document: tests build routers with
# `common::build_router`, which validates every response, and the
# conformance sweep drives the documented refusals, storage failures,
# overloads and timeouts. Needs DATABASE_URL (sqlx::test).
export DATABASE_URL=postgres://factory:factory_dev_password@127.0.0.1:5432/factory
cargo test -p factory-api --test conformance_sweep
```

- A new operation or status needs a test that provokes it. Build test routers
  with `common::build_router`, which checks every response.
- Add routes with `OpenApiRouter::routes(routes!(..))` in `factory-api`, or
  `ui_route` for browser pages in `factory-web`. `clippy.toml` bans the raw
  router methods.

# Tips
To update a workflow via docker
```bash
docker compose exec -T factory factory workflow update plan-review-implement \
  --file /dev/stdin --expected-revision 1 < examples/plan-review-implement.yaml
```

# More

- Example workflows: [`examples/`](examples/)
- API spec: [`api/openapi.yaml`](api/openapi.yaml)
- All options: `factory <command> --help`
- Skills used: [`rust_skills`](https://github.com/devfire/rust-skills)
- License: [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE) (`LicenseRef-MITNC-1.0`)
