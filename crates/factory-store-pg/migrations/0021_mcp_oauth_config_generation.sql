-- Issue #189: tie an in-flight MCP OAuth login to the server configuration it
-- started from. Unlike `token_generation`, this counter ignores token refreshes,
-- so a background refresh does not invalidate a login in progress.
ALTER TABLE mcp_servers
    ADD COLUMN oauth_config_generation BIGINT NOT NULL DEFAULT 0;
ALTER TABLE mcp_oauth_auth_requests
    ADD COLUMN oauth_config_generation BIGINT NOT NULL DEFAULT 0;
