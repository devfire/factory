-- Issue #145: per-tenant forge identity through a GitHub App, and
-- repositories as first-class resources. No forge token is ever stored:
-- an installation id is not a secret, and tokens are minted per task.

CREATE TABLE forge_connections (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    installation_id BIGINT NOT NULL,
    account_id BIGINT NOT NULL,
    account_login TEXT NOT NULL,
    account_type TEXT NOT NULL CHECK (account_type IN ('user', 'organization')),
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    disconnected_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, id)
);
-- One installation belongs to at most one tenant at a time.
CREATE UNIQUE INDEX idx_forge_connections_installation
    ON forge_connections (host, installation_id) WHERE disconnected_at IS NULL;

-- Transient PKCE state for connecting, bound to the user and tenant that
-- started it.
CREATE TABLE forge_connect_requests (
    state_sha256 TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    account TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_forge_connect_requests_expires
    ON forge_connect_requests (expires_at);

CREATE TABLE repositories (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL,
    forge_repository_id BIGINT NOT NULL,
    owner TEXT NOT NULL,
    name TEXT NOT NULL,
    clone_url TEXT NOT NULL,
    default_workflow_id UUID NULL,
    environment_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    limits_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    run_access TEXT NOT NULL CHECK (run_access IN ('members', 'admins', 'users')),
    workflow_policy TEXT NOT NULL CHECK (workflow_policy IN ('any', 'saved_only')),
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    archived_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, connection_id) REFERENCES forge_connections(tenant_id, id),
    FOREIGN KEY (tenant_id, default_workflow_id) REFERENCES workflows(tenant_id, id)
);
CREATE UNIQUE INDEX idx_repositories_active
    ON repositories (tenant_id, connection_id, forge_repository_id) WHERE archived_at IS NULL;

-- Members granted run access when run_access = 'users'. Leaving the tenant
-- removes the grant.
CREATE TABLE repository_run_users (
    tenant_id UUID NOT NULL,
    repository_id UUID NOT NULL,
    user_id UUID NOT NULL,
    PRIMARY KEY (tenant_id, repository_id, user_id),
    FOREIGN KEY (tenant_id, repository_id)
        REFERENCES repositories(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, user_id)
        REFERENCES tenant_memberships(tenant_id, user_id) ON DELETE CASCADE
);

ALTER TABLE workflow_runs
    ADD CONSTRAINT workflow_runs_repository_fk
        FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id);
