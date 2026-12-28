# Spec: Multi-tenancy + GitHub OAuth identity (replace API-key auth)

Status: historical — phases 1–3 are implemented (identity core, tenant data
scoping incl. SSE 60 s re-validation and the forge/local-repos gate, plus role
enforcement, approval separation-of-duties and admin session revocation), and
local username/password login now coexists with GitHub OAuth (startup fails
closed with neither provider). This document is kept only as design history;
see `mem:identity` for the current behaviour. Depends on: nothing. Followed
by: per-tenant LLM providers (separate issue).

## Problem

Factory is single-tenant full-trust: `FACTORY_API_KEYS="principal:token"` env keys are the
only auth, any valid key can list/read/approve every run of every principal, the Web UI
login takes a raw API token, and no row in the database carries a tenant. LLM provider
keys (planned) cannot be stored safely on top of this: any key holder could exfiltrate
every principal's credentials.

## Goals

1. **Fully multi-tenant**: every workflow, run, artifact, approval, event, session and
   (future) LLM provider belongs to exactly one tenant; cross-tenant access is impossible
   through the API, Web UI, CLI, or SSE.
2. **GitHub OAuth is the only login**: delete `FACTORY_API_KEYS`, `ApiKeyStore`,
   the Bearer-token login form, and CLI `--api-key`/`FACTORY_API_KEY`. No Factory-issued
   long-lived API keys.
3. **Provider-agnostic identity core**: GitHub is the first implementation behind a trait,
   so a GitLab implementation later (OAuth2/OIDC, groups instead of orgs, possibly
   self-managed instances) needs no schema changes.
4. **Fail-closed login allowlist**: GitHub OAuth authenticates anyone on GitHub; without an
   explicit gate, any GitHub user could auto-create a personal tenant and run workloads on
   the workers. Startup refuses to serve logins unless at least one allowlist is set or
   open registration is explicitly opted into (see "Login allowlist").

## Non-goals

- GitLab implementation (design-for only).
- Per-tenant DBs/schemas.
- Storing GitHub access tokens (see Threats).
- Roles beyond a minimal `owner|admin|member` (approval separation-of-duties is phase 3).
- CI/headless automation auth (service accounts, scoped API tokens): automation uses a
  device-flow CLI session for now; a non-interactive minting story is a follow-up issue.
- Per-tenant fairness: worker quotas/scheduling fairness and per-tenant SSE caps are out
  of scope (global caps remain; a noisy tenant can starve others until a follow-up).
- Local-dev identity stub: contributors running `factory dev` register their own
  localhost GitHub OAuth App (callback `http://127.0.0.1:8080/auth/github/callback`, one
  app per developer/deployment — documented in README). No loopback stub provider is
  shipped; integration tests use an in-memory fake `IdentityProvider` instead.

**Decision — Postgres RLS deferred deliberately.** V1 isolation is application-level:
tenant-scoped store ports as the single choke point, composite tenant FKs in the
database, and cross-tenant integration tests both ways. RLS from day one would also
require denormalizing `tenant_id` onto every child table, splitting DB roles
(migrator/api/worker), a bypass policy for lease-fenced worker/sweep system paths, and
`SET LOCAL` discipline on every transaction over the sqlx pool — a large, hard-to-verify
surface before the query sites are stable. Revisit trigger: adding any direct-SQL or
per-tenant reporting surface that bypasses the store ports, or a compliance requirement.
Child tables therefore carry no `tenant_id` in v1; they are reachable only through
their run.

## Identity abstraction

One consumer-owned trait in `factory-core` (sealed; only this workspace implements it):

The access token never escapes the provider implementation: code exchange and membership
fetch are one operation, so no caller can accidentally store or log the token.

```rust
pub trait IdentityProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;               // Github | Gitlab (extensible text)
    fn authorize_url(&self, state: &str, pkce_challenge: &str) -> Url;
    async fn authenticate(&self, code: &str, verifier: &str)
        -> Result<AuthenticatedIdentity, IdentityError>;
}

pub struct AuthenticatedIdentity {
    pub identity: ExternalIdentity,
    pub memberships: Vec<ExternalMembership>,     // already filtered to active memberships
}
pub struct ExternalIdentity { pub subject: String, pub login: String, pub email: Option<String> }
pub struct ExternalMembership { pub external_group_id: String, pub name: String, pub role: ExternalRole }
```

GitHub mapping: `subject` = numeric user id from `GET /user` (immutable; `login` is a
cached display snapshot only). Memberships from `GET /user/memberships/orgs`, **filtered
to `state == "active"`** (pending invites must not grant access); org `administrator` →
tenant `admin`, `member` → `member`. Pagination (`Link` header, default 30/page) must be
followed. Scopes: `read:user read:org`. GitLab later: OIDC discovery, `sub` subject,
`GET /user/groups` (flatten subgroups per policy), maintainer/owner → `admin`.
All external ids are `TEXT` — never bigint — so both providers fit.

GitHub gotcha for operators (document in README): orgs that restrict third-party OAuth
Apps silently omit themselves from `GET /user/orgs` until an org admin approves the app,
so an allowed org may not appear in the tenant switcher until approval.

Per-provider config is server-side env only, fail-closed at startup:
`FACTORY_GITHUB_CLIENT_ID/SECRET` now; `FACTORY_GITLAB_CLIENT_ID/SECRET` and a
self-managed base-url override later. One OAuth app per deployment (GitHub allows one
callback URL per app): `https://<factory>/auth/github/callback`.

## Login allowlist (fail-closed)

Env config, numeric immutable ids (never slugs/logins, which can be renamed/reclaimed):

- `FACTORY_ALLOWED_GITHUB_USER_IDS` — comma-separated GitHub user ids.
- `FACTORY_ALLOWED_GITHUB_ORG_IDS` — comma-separated GitHub org ids; an active membership
  in one of these orgs admits the user (and that org's tenant).
- `FACTORY_ALLOW_ANY_GITHUB_USER=true` — explicit opt-in to open registration (anyone
  gets a personal tenant). Deliberately loud in logs at startup.

Startup fails unless at least one of the three is set. Authorization at callback:
allowed iff subject ∈ user ids, **or** any *active* membership ∈ org ids, **or** open
flag. A user admitted by user-id alone does not join org tenants that are not listed.
Personal tenants auto-create only for admitted users. GitLab gets analogous
user/group-id allowlists when implemented.

## Tenant model

Factory owns tenant rows; the IdP owns membership truth. On each login the membership
sync upserts/removes rows (a user removed from the GitHub org loses access at next
login; sessions live ≤12h, bounding staleness).

```sql
users               (id UUID PK, created_at)
identities          (user_id FK, provider TEXT, external_subject TEXT, external_login TEXT,
                     UNIQUE(provider, external_subject))
tenants             (id UUID PK, kind personal|group, display_name TEXT, slug TEXT UNIQUE,
                     source_provider TEXT, source_external_group_id TEXT,
                     UNIQUE(source_provider, source_external_group_id) WHERE source IS NOT NULL)
tenant_memberships  (tenant_id FK, user_id FK, role owner|admin|member,
                     source provider|grant|override, synced_at, PK(tenant_id,user_id))
tenant_membership_removals (tenant_id FK, user_id FK, removed_at, PK(tenant_id,user_id))
sessions            (token_sha256 PK, user_id FK, tenant_id FK, kind browser|cli,
                     expires_at, created_at, revoked_at)
oauth_auth_requests (state_sha256 PK, code_verifier TEXT, next TEXT, expires_at, created_at)
                     -- transient (10 min), row deleted atomically on callback, see PKCE below
oauth_device_codes  (device_code_sha256 PK, user_code TEXT UNIQUE, user_id FK NULL,
                     tenant_id FK NULL, interval_secs INT DEFAULT 5, next_poll_at TIMESTAMPTZ,
                     expires_at, authorized_at, consumed_at NULL)
                     -- NO session token column; rows kept until expiry after consumption
                     -- (consumed_at) so repeat polls answer 410, then swept
```

- Personal tenant: auto-created on first login (`kind=personal`, owner = the user).
- Group tenant: created/linked on first membership sync (`source_provider='github'`,
  group id = GitHub org id). Same columns accept a future GitLab group link.
- Slug is an **immutable** routing key generated once at creation from provider + numeric
  external id (`github-user-12345`, `github-org-67890`); `UNIQUE(slug)` globally, so
  personal/org and GitHub/GitLab namespaces can never collide, and IdP renames touch only
  the mutable `display_name` snapshot. CLI/UI accept slug or UUID.
- Roles: `owner` exists **only** on personal and `legacy` tenants. Group tenants have
  `admin|member` only (GitHub org admin → tenant admin); there is no group-tenant owner
  and therefore no sole-owner protection to reconcile with sync — IdP membership is truth
  for group tenants, including losing the last admin externally (recovery via the offline
  grant CLI below, which is DB-operator break-glass, not an HTTP path).
- Active tenant lives on the server-side session row, never in a client-asserted header.
  Switching tenant rotates the session token and re-checks membership (UI switcher;
  CLI: `factory tenant use <slug>`). The rotated session keeps the original expiry, so
  switching never extends the 12h bound.
- `ui_sessions` is replaced by `sessions` (drops `principal`/`api_key_sha256`).
- Break-glass bootstrap for self-hosted upgrades: offline CLI
  (`factory tenant grant --tenant legacy --github-user-id <numeric-id> --role owner`,
  DB-only, no HTTP) so an operator can seed access before any GitHub login exists.
  Keyed on the immutable numeric subject only — never on mutable login, which can be
  renamed/reclaimed between grant and first login. A `--github-login` convenience may
  resolve login→id via the GitHub API and print the id for confirmation, but only the
  resolved id is stored.
- A grant is recorded with `source = 'grant'`. In a group tenant, login sync neither removes
  it nor changes its role, whatever the provider reports, so it also outlives the user
  leaving the organisation.

## Runtime administration (issue #227)

- **Memberships**: `GET|POST /v1/tenants/{tenant_id}/memberships` and
  `PATCH|DELETE .../memberships/{user_id}`, for admins of the caller's own tenant and for
  accounts that already exist. Adding creates a `grant`. Changing the role of a
  provider-managed group membership creates an `override`: sync keeps the role but still
  removes the membership once the provider drops it (and a later rejoin takes the
  provider's role again). Removal revokes the user's sessions in the tenant and records a
  tombstone that sync honours until the user is granted again.
- Only an owner can grant or touch `owner`; group tenants take no owner. A change may not
  leave a tenant without an enabled admin, or without an owner where it had one. These
  checks run under a tenant row lock. Provider sync is not bound by them.
- Personal tenants: the user's own membership is immutable, and only the local operator may
  add members, so that self-registered users cannot probe for accounts or pull others into
  their workspace.
- **Local accounts** are deployment-wide, and every user is an owner somewhere, so no tenant
  role administers them. `/v1/local-users` belongs to the operator account named by
  `--local-username`. It cannot reset or disable itself: `PUT /v1/me/password` requires the
  current password. Password change, reset and disable revoke all sessions and unredeemed
  device approvals. Creating never overwrites an existing account.
- **Headless login**: `POST /auth/local/token` (`factory login --local`) mints a `cli`
  session in the personal tenant; only with local login enabled, with the browser form's
  attempt budget, and one `401` for unknown, disabled and wrong-password.

## Data scoping
Migration `0010` (phase 1 identity tables land in `0009`; current head is
`0008_idempotency_keys_state.sql`):

- `workflows.tenant_id NOT NULL FK` + `UNIQUE(tenant_id, id)`; active-name uniqueness
  becomes `UNIQUE(tenant_id, name) WHERE archived_at IS NULL`.
- `workflow_revisions.tenant_id NOT NULL` (denormalized from the parent workflow in the
  same transaction) + `UNIQUE(tenant_id, workflow_id, revision)`.
- `workflow_runs.tenant_id NOT NULL FK` + index `(tenant_id, created_at DESC)`, and the
  existing `(workflow_id, workflow_revision)` FK is replaced by the composite
  `(tenant_id, workflow_id, workflow_revision) REFERENCES workflow_revisions(...)` — a
  run can never reference another tenant's workflow revision, enforced by the database,
  not just by query filters. Tasks, artifacts, approvals, events are scoped through
  their run (joins in the store layer); this is the single choke point.
- Actor columns: add nullable `created_by_user_id UUID REFERENCES users(id)` /
  `reviewer_user_id UUID REFERENCES users(id)` populated going forward, and **retain**
  the existing `created_by` / `reviewer` TEXT columns as immutable login snapshots for
  audit display of historical rows (they stop being identity; the FK is identity).
- Idempotency scopes gain the tenant and actor:
  `create_run:{tenant_id}:{user_id}`, `create_workflow:{tenant_id}:{user_id}`, etc.
  (`Principal` is deleted with env-key auth; scopes are keyed on the immutable user id.)
- Backfill: one `legacy` tenant owns all pre-existing rows.

Store ports take a typed context instead of bare `principal: &str`:

```rust
pub struct AuthContext { pub user_id: UserId, pub tenant_id: TenantId, pub role: TenantRole }
```

`RunQueryStore` read paths (`get_run`, `list_runs`, artifacts, approvals, events) and all
`WorkflowPort` methods are tenant-scoped; cross-tenant ids return `NotFound`, never
`Forbidden` (no existence oracle). Worker-internal fenced transitions and sweeps stay
system-scoped (lease-fenced by task id); `ClaimedTask` gains `tenant_id` so the worker
plane (and future provider decrypt) is tenant-aware.

## Auth flows

- **Browser**: `GET /auth/github` → create an `oauth_auth_requests` row (state, plaintext
  PKCE `code_verifier`, sanitized `next`, 10-min expiry; the verifier cannot be hashed —
  GitHub needs the original at exchange) and set a cookie carrying only the random state
  → GitHub → `GET /auth/github/callback`: the row is **deleted atomically in the same
  transaction that consumes it** (single-use, so a callback cannot be replayed), then
  `authenticate(code, verifier)` → allowlist check → membership sync → create session →
  redirect to `next`. Expired rows are swept with the other maintenance prunes.
  Implementation notes: verify `cookie_state == query_state` in constant time **before**
  the row lookup (this is what blocks login CSRF own-site), and run the
  `DELETE ... RETURNING` consume in its own short transaction **before** calling
  `authenticate()` — never hold a pooled Postgres connection across the outbound GitHub
  HTTP call; membership sync + session creation run in a second transaction afterwards.
  Cookie attributes are load-bearing here: GitHub's callback redirect is a cross-site
  top-level navigation, so the state cookie **must be `SameSite=Lax`** (`Strict` would
  withhold it and every login would fail), `Path=/auth`. The session cookie is
  `HttpOnly; SameSite=Lax; Path=/` (replacing today's `Path=/ui; SameSite=Strict` at
  `crates/factory-web/src/auth.rs:250`) so deep links from GitHub/Slack into `/ui/...`
  stay logged in. `Secure` whenever the effective scheme is https.
  **Cookie-vs-API rule (explicit):** the cookie authenticates **`/ui/*` and `/auth/*`
  only**. `/v1/*` never authenticates via cookie — it accepts `Authorization: Bearer
  <cli-kind session token>` exclusively (today's `/v1` bearer layer, `crates/factory-api/src/lib.rs:139`,
  carries no CSRF/Origin checks, so cookie auth there would be a CSRF hole; a bearer
  header is not an ambient credential and needs none). Browsers will still send the
  cookie to `/v1/*` (`Path=/`), but the API ignores it for auth. UI POSTs keep their
  session-bound CSRF tokens, which is what makes `Lax` safe there.
- **CLI**: `factory login` uses the OAuth device flow (RFC 8628):
  `POST /auth/device/code` (rate-limited per IP) → user approves at the verification URL →
  CLI polls **`POST /auth/device/token`** with the device_code in the body (never a query
  string — it is bearer-like and must not land in proxy logs).
  Minting rule: browser approval only marks the `oauth_device_codes` row authorized by
  (user, tenant) — no session token exists yet, because a stored hash could never be
  un-hashed back to the poller. On the first successful poll, one transaction creates
  the `kind=cli` session row, sets `consumed_at` (row kept until expiry so repeats are
  distinguishable), and returns the raw token exactly once in that response. Poll
  outcomes are distinct: unknown code → `400 invalid_grant`; expired → `400
  expired_token`; consumed → `410` (CLI restarts login rather than polling forever).
  The CLI stores the token at `~/.config/factory/credentials` (`0600`).
  `factory logout` revokes it (`POST /v1/auth/logout`), `factory tenant use` rotates
  it (`POST /v1/auth/tenant/switch`); `factory whoami` shows user/tenant/role.
  No `--api-key` flag, no env key. `user_code` is globally `UNIQUE` (generated random
  from an unambiguous alphabet with retry-on-conflict).
  `/auth/device/token` is **not throttled per IP** (a 5 s poll is 12/min, so a shared
  limit would lock out a whole NAT): enforcement is per device_code via
  `next_poll_at`/`interval_secs` on the row — early polls get `slow_down` and the
  interval doubles (RFC 8628 §3.5).
  `/auth/device/*` and `POST /v1/auth/{logout,tenant/switch}` are served by
  `factory-api` (state machine: `AuthService`) and listed in `api/openapi.yaml`.
  The device routes answer errors as `{"error": ...}`; `/v1/auth/*` require the
  Bearer token and answer RFC 9457 problem details. The browser approval page
  (`/auth/device`, `/auth/device/approve`) is served by `factory-web`.
- The GitHub access token is used only inside `authenticate()` and is then
  **discarded**, never stored or logged. Forge access is separate: a per-tenant
  GitHub App installation (issue #145, below).
- Existing UI protections carry over: per-IP login throttle applies to the device-code
  issuance and browser login initiation (not device polling); session-bound CSRF
  unchanged in shape.

## Forge identity and shared worker-plane resources

Forge credentials are per tenant and per repository (issue #145). There is no
deployment-wide forge token.

- A tenant admin connects a GitHub App installation. Connecting needs the Factory
  session that started it and proof, from GitHub, of being the account or an admin
  of the organization. An installation belongs to at most one tenant.
- A repository is a tenant resource under a connection: environment, budget
  ceilings, run access and workflow policy.
- Workers resolve credentials by (tenant, repository) and mint installation tokens
  limited to that repository: read-only for checkout, write just before publishing,
  revoked after use and never passed into the sandbox. A bare `repo_url` run gets
  no forge credential.
- Uninstalling the App stops GitHub issuing tokens. Disconnecting in Factory stops
  new tasks and runs; a task already executing can still publish.
- The worker holds the App private key, so a compromised worker reaches every
  installation of the App.
- GitLab is not supported yet.

`--allow-local-repos` remains a deployment-trusted escape hatch only: a run in one
tenant could reference other tenants' checkouts on the worker. Enabling it while
more than one tenant exists logs a startup error-level warning and is incompatible
with untrusted multi-tenancy until per-tenant repo allowlists exist.

## Deletions

`FACTORY_API_KEYS` parsing and `ApiKeyStore` (`crates/factory-api/src/auth.rs`),
`require_bearer_auth`, the token login form, `ui_sessions.api_key_sha256`,
`--api-key`/`FACTORY_API_KEY` in `ApiClientArgs`, OpenAPI bearer scheme →
cookie/device session scheme, README single-tenant section.

## Threats / notes

- OAuth client secret lives only in `serve`/`dev` env; `worker` never needs it.
- Membership staleness bounded by session lifetime. There is **no admin re-sync
  endpoint**: GitHub tokens are discarded at login, so the server cannot query GitHub
  for another user. The admin lever (phase 3) is **session revocation** — revoke a
  user's sessions in a tenant, forcing a fresh OAuth login, which re-syncs memberships.
- Metrics stay global low-cardinality (no tenant labels) to avoid unbounded cardinality.
- SSE streams (`crates/factory-web/src/sse.rs:100`): today the run is authorized once at
  connect, then polled in a spawned task. Streams carry the session they were opened
  with and **re-validate every 60 s** (session exists, not revoked, tenant still matches
  the run's tenant); a negative answer terminates the stream. Bounded staleness is
  therefore 60 s, not "until the run finishes". A store error is not an answer: the
  check retries with backoff, and the stream closes after 60 s without one.
- `sweep_maintenance` also prunes expired `oauth_auth_requests`, expired/consumed
  `oauth_device_codes`, and expired/revoked sessions (revoked rows kept until natural
  expiry for audit, then swept).

## Phases

1. **Identity core** (migration `0009`): provider trait + GitHub impl,
   `users/identities/tenants/tenant_memberships/sessions/oauth_auth_requests/oauth_device_codes`,
   browser + device flows, login
   allowlist (fail-closed startup), delete API-key auth, `legacy` tenant backfill,
   offline grant CLI (`--github-user-id`).
2. **Data scoping**: `tenant_id` columns + composite tenant FKs, scoped store ports,
   per-tenant workflow names, cross-tenant tests (API + UI + SSE return 404/no-leak for
   the other tenant's ids), SSE 60 s re-validation, local-repo gate above.
3. **Authorization**: tenant roles enforced (admin-only tenant/provider admin later),
   approval rules, membership audit events, admin session revocation (the re-sync lever).
4. **Per-tenant LLM providers** (separate issue; depends on 1–3).

## Acceptance

- Two GitHub users in different orgs cannot see or act on each other's workflows, runs,
  artifacts, approvals, or events (integration tests both ways); a run row cannot
  reference another tenant's workflow revision (composite FK test).
- A GitHub user outside every allowlist (and without the open flag) cannot log in or
  create a personal tenant; startup fails with no allowlist and no open flag.
- Device flow: token poll is POST-only, raw session token returned exactly once,
  repeat polls get `410` (unknown `400 invalid_grant`, expired `400 expired_token`),
  fast polls get `slow_down` without tripping the IP login throttle.
- Cookie auth on `/v1/*` is rejected (cookie-only request → 401); `/v1/*` mutation with
  a Bearer CLI token and no Origin/CSRF headers still works (CLI unaffected).
- OAuth callback replay: second use of the same state fails (row deleted on first
  consumption); expired `oauth_auth_requests` rows are swept.
- `grep -r FACTORY_API_KEY` (excluding historical migrations/docs) is empty; server
  refuses to start without GitHub OAuth config.
- Adding GitLab later touches only a new `IdentityProvider` impl + membership mapping —
  no migration (challenge point for phase-1 review).
