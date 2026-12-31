# Tenant MCP servers and skills

## MCP (remote-only; no stdio servers)
- Code: `factory-dsl/src/mcp.rs` (server refs on `omp_yolo`), `factory-core/src/{mcp/,mcp_oauth.rs,worker/mcp_credentials}`, `factory-store-pg/src/mcp_servers/`, `factory-api/src/mcp_oauth_client/`, `factory-api/src/mcp_engine.rs`, `factory-web/src/mcp_auth.rs`, `factory-harness/src/proxy/mcp*.rs`.
- Sandbox reaches MCP only through the host proxy: tool policy, per-grant request/concurrency caps, response deadline, SSE idle timeout, preflight.
- Egress policy (`factory-core/src/egress.rs`, single source) must check the request URL (`scope_for_url`), not just DNS answers: resolvers never learn the port, and hyper-util skips them for IP literals. All pinned outbound clients are built by `factory-egress` (`outbound_client` + `PinnedEgressResolver`, redirects off by construction): `McpHttpClient` (harness) and `McpOAuthHttpClient` (api) each hold a public-only and a private-allowed client and pick one per URL. Blocked metadata addresses include Google Cloud IPv6 `fd20:ce::254` (ULA, otherwise private-allowed-eligible) alongside AWS `fd00:ec2::254`.
- Credentials HPKE-sealed, snapshotted per run, refreshed by workers under generation/lease fencing. Never retire a private key while `mcp_servers`/`llm_providers` rows reference its `key_id`.
- `--mcp-private-allowlist`/OAuth client profiles parsed once by the composition root for serve and worker; MCP OAuth app callback `/auth/mcp/callback`, separate from login.
- CI canary `omp_mcp_isolation_canary` pins omp 19.8.8.

## Skills
- Tenant-scoped `SKILL.md` documents (`factory-core/src/skill.rs`, bounded before YAML parse, no anchors/aliases); migrations `0014`, `0016`, `0048` (`(tenant_id, blob_id)` indexes backing the at-most-hourly orphan-blob prune); API `/v1/skills`, UI `/ui/skills`.
- `omp_yolo` `skills`: omitted = all skills in the run snapshot, `[]` = none, list = only those.
