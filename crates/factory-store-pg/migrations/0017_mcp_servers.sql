-- Remote-only MCP servers (issue #105). No stdio transport, no pasted keys.
CREATE TABLE IF NOT EXISTS mcp_servers (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL CHECK (name ~ '^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$'),
    transport TEXT NOT NULL CHECK (transport IN ('http', 'sse')),
    endpoint_url TEXT NOT NULL CHECK (endpoint_url ~ '^https://'),
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('none', 'oauth2')),
    auth_status TEXT NOT NULL DEFAULT 'pending_auth' CHECK (auth_status IN ('not_required','pending_auth','connected','expired','refresh_failed')),
    oauth_config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    oauth_scopes TEXT NULL,
    oauth_client_profile TEXT NULL,
    secret_encrypted BYTEA NULL,
    key_id TEXT NULL,
    token_generation BIGINT NOT NULL DEFAULT 0,
    token_expires_at TIMESTAMPTZ NULL,
    has_refresh_token BOOLEAN NOT NULL DEFAULT false,
    last_auth_error TEXT NULL,
    refresh_lease_until TIMESTAMPTZ NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    connected_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    connected_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    CHECK ((secret_encrypted IS NULL) = (key_id IS NULL)),
    CHECK (auth_mode <> 'none' OR secret_encrypted IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_mcp_servers_tenant_name ON mcp_servers (tenant_id, name);

CREATE TABLE IF NOT EXISTS workflow_mcp_servers (
    tenant_id UUID NOT NULL,
    workflow_id UUID NOT NULL,
    mcp_server_id UUID NOT NULL,
    allowed_tools_json JSONB NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, workflow_id, mcp_server_id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES workflows(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES mcp_servers(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS run_mcp_servers (
    tenant_id UUID NOT NULL,
    run_id UUID NOT NULL,
    mcp_server_id UUID NOT NULL,
    name TEXT NOT NULL,
    transport TEXT NOT NULL CHECK (transport IN ('http', 'sse')),
    endpoint_url TEXT NOT NULL CHECK (endpoint_url ~ '^https://'),
    auth_mode TEXT NOT NULL CHECK (auth_mode IN ('none', 'oauth2')),
    connected_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    oauth_client_id TEXT NULL,
    oauth_resource TEXT NULL,
    binding_allowed_tools_json JSONB NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, run_id, mcp_server_id),
    UNIQUE (tenant_id, run_id, name),
    FOREIGN KEY (tenant_id, run_id) REFERENCES workflow_runs(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES mcp_servers(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_run_mcp_servers_run ON run_mcp_servers (tenant_id, run_id);

-- Core NewMcpOAuthRequest carries metadata only; redirect_uri/next are
-- nullable here because the #104 port type does not carry them (gap noted).
CREATE TABLE IF NOT EXISTS mcp_oauth_auth_requests (
    state_sha256 TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    mcp_server_id UUID NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    issuer TEXT NULL,
    resource TEXT NULL,
    authorization_endpoint TEXT NULL,
    token_endpoint TEXT NULL,
    registration_endpoint TEXT NULL,
    client_id TEXT NULL,
    client_profile TEXT NULL,
    token_endpoint_auth_method TEXT NULL,
    scopes_requested TEXT NULL,
    redirect_uri TEXT NULL,
    next TEXT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, mcp_server_id) REFERENCES mcp_servers(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_mcp_oauth_requests_expires ON mcp_oauth_auth_requests (expires_at);

CREATE TABLE IF NOT EXISTS mcp_server_audit_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    mcp_server_id UUID NULL,
    action TEXT NOT NULL CHECK (action IN ('created','updated','deleted','enabled','disabled','oauth_connected','oauth_relogin','oauth_disconnected','bound','unbound','bindings_replaced')),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_server_audit_tenant_created ON mcp_server_audit_events (tenant_id, created_at DESC, id DESC);

ALTER TABLE task_attempts ADD COLUMN IF NOT EXISTS mcp_servers_json JSONB NOT NULL DEFAULT '[]'::jsonb;
