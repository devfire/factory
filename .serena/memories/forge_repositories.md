# Forge and registered repositories

- Only forge identity is a per-tenant GitHub App installation. No deployment-wide/worker forge tokens (`FACTORY_FORGE_TOKEN_*`, `FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED` removed). GitLab connect/publish unsupported.
- Code: domain `factory-core/src/{forge,repository}.rs`; GitHub adapter `factory-harness/src/forge.rs`; store `factory-store-pg/src/repositories.rs` (migrations `0020`, `0028`, `0029`); connect flow `factory-api/src/forge_connect.rs` + `factory-web/src/forge_auth.rs` (`/auth/forge/github/callback`).
- Connect (tenant admin) proves on GitHub that the user is the account/org admin (installation can be connected without a prior Factory user account link via migration `0028`); an installation belongs to at most one tenant. UI supports one-button connect/disconnect and discover-and-pick repository registration/removal.
- Repository settings: environment (snapshotted on the run), budget ceilings, run access (`members|admins|users`), workflow policy (`any|saved_only`). Repositories carry no default workflow (`0029_explicit_workflows.sql`): every run, work item, intake rule, and schedule must name its workflow explicitly.
- Repository discovery narrows the installation token to metadata read, pages under the response cap, and revokes the token on failure. Bulk registration (`/v1/repositories/bulk`) validates through the bulk DTO and reports per-name results.
- Worker mints single-repository tokens: read for checkout, write just before publish, revoked after use, never in the sandbox. Commits/PRs name requesting user and run.
- Raw `repo_url` runs get no forge credential.
- API `/v1/forge/connections`, `/v1/repositories` (+ `/bulk`); CLI `factory forge`, `factory repo`, `run --repository <id>`.
- App config: `FACTORY_GITHUB_APP_{ID,SLUG,PRIVATE_KEY,PRIVATE_KEY_FILE,CLIENT_ID,CLIENT_SECRET,HOST}` (+ `FACTORY_GITHUB_APP_WEBHOOK_SECRET` for `/webhooks/github`); separate from login OAuth `FACTORY_GITHUB_CLIENT_*`.
