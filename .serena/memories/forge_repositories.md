# Forge and registered repositories

- Only forge identity is a per-tenant GitHub App installation. No deployment-wide/worker forge tokens (`FACTORY_FORGE_TOKEN_*`, `FACTORY_GLOBAL_FORGE_TOKENS_TRUSTED` removed). GitLab connect/publish unsupported.
- Code: domain `factory-core/src/{forge,repository}.rs`; GitHub adapter `factory-harness/src/forge.rs`; store `factory-store-pg/src/repositories.rs` (migration `0020`); connect flow `factory-api/src/forge_connect.rs` + `factory-web/src/forge_auth.rs` (`/auth/forge/github/callback`).
- Connect (tenant admin) proves on GitHub that the user is the account/org admin; an installation belongs to at most one tenant.
- Repository settings: default workflow, environment (snapshotted on the run), budget ceilings, run access (`members|admins|users`), workflow policy (`any|saved_only`).
- Worker mints single-repository tokens: read for checkout, write just before publish, revoked after use, never in the sandbox. Commits/PRs name requesting user and run.
- Raw `repo_url` runs get no forge credential.
- API `/v1/forge/connections`, `/v1/repositories`; CLI `factory forge`, `factory repo`, `run --repository <id>`.
- App config: `FACTORY_GITHUB_APP_{ID,SLUG,PRIVATE_KEY,PRIVATE_KEY_FILE,CLIENT_ID,CLIENT_SECRET,HOST}`; separate from login OAuth `FACTORY_GITHUB_CLIENT_*`.
