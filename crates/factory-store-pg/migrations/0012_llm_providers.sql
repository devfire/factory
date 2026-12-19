-- Phase 4 of #51 (issue #52): per-tenant LLM provider connections.
-- Tenants log in at the provider (PKCE) and Factory stores the minted
-- derived credential, HPKE-encrypted (serve holds only the public key;
-- workers hold the private-key ring). No plaintext secrets, no manually
-- pasted long-lived provider keys. Federation connections store only
-- non-secret config_json (secret_encrypted/key_id both NULL).

CREATE TABLE IF NOT EXISTS llm_providers (
    -- App-generated (Uuid::new_v4 in Rust BEFORE sealing): the id is part
    -- of the HPKE AEAD AAD, so there is deliberately no DB default.
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    display_name TEXT NOT NULL,
    key_label TEXT NULL,
    account_label TEXT NULL,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    secret_encrypted BYTEA NULL,
    key_id TEXT NULL,
    provider_expires_at TIMESTAMPTZ NULL,
    local_expires_at TIMESTAMPTZ NULL,
    spend_ceiling_micros_usd BIGINT NULL CHECK (spend_ceiling_micros_usd IS NULL OR spend_ceiling_micros_usd >= 0),
    spent_micros_usd BIGINT NOT NULL DEFAULT 0 CHECK (spent_micros_usd >= 0),
    last_validated_at TIMESTAMPTZ NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    -- Actor of the LATEST connect/relogin (updated by the relogin callback).
    connected_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    -- Immutable actor of the FIRST connect; never updated after insert.
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, id, kind),
    -- Ciphertext can never exist without a key_id (and vice versa);
    -- federation connections have neither.
    CHECK ((secret_encrypted IS NULL) = (key_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_llm_providers_tenant_kind
    ON llm_providers (tenant_id, kind, created_at);

-- Many-to-many workflow bindings, at most one connection per kind per
-- workflow (enforced here, not by app code).
CREATE TABLE IF NOT EXISTS workflow_llm_providers (
    tenant_id UUID NOT NULL,
    workflow_id UUID NOT NULL,
    llm_provider_id UUID NOT NULL,
    kind TEXT NOT NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, workflow_id, llm_provider_id),
    UNIQUE (tenant_id, workflow_id, kind),
    FOREIGN KEY (tenant_id, workflow_id)
        REFERENCES workflows(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, llm_provider_id, kind)
        REFERENCES llm_providers(tenant_id, id, kind) ON DELETE CASCADE
);

-- Inline-run connections: join table (no UUID[] column) so the same
-- composite FKs + UNIQUE(tenant_id, run_id, kind) hold in Postgres.
-- Requires this unique constraint on the runs table.
ALTER TABLE workflow_runs
    ADD CONSTRAINT workflow_runs_tenant_id_key UNIQUE (tenant_id, id);

CREATE TABLE IF NOT EXISTS run_llm_providers (
    tenant_id UUID NOT NULL,
    run_id UUID NOT NULL,
    llm_provider_id UUID NOT NULL,
    kind TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, run_id, llm_provider_id),
    UNIQUE (tenant_id, run_id, kind),
    FOREIGN KEY (tenant_id, run_id)
        REFERENCES workflow_runs(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, llm_provider_id, kind)
        REFERENCES llm_providers(tenant_id, id, kind) ON DELETE CASCADE
);

-- Spend-the-ceiling ledger attribution: the pinned connection an attempt
-- drew from (NULL for fuzzy multi-provider grants and no-LLM attempts).
ALTER TABLE task_attempts
    ADD COLUMN llm_provider_id UUID NULL REFERENCES llm_providers(id) ON DELETE SET NULL;

-- Transient PKCE state for POST /auth/llm/{kind}/connect (Phase 1 pattern):
-- the verifier stays plaintext (the provider needs the original), the row
-- is atomically consumed at callback and swept after expiry.
CREATE TABLE IF NOT EXISTS llm_oauth_auth_requests (
    state_sha256 TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    provider_kind TEXT NOT NULL,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    -- NULL on initial connect (MATCH SIMPLE); on relogin the composite FK
    -- enforces same-tenant + same-kind in the database.
    relogin_provider_id UUID NULL,
    key_label TEXT NULL,
    next TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, relogin_provider_id, provider_kind)
        REFERENCES llm_providers(tenant_id, id, kind) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_llm_oauth_requests_expires
    ON llm_oauth_auth_requests (expires_at);

-- Append-only audit (mutation actor/tenant/action; never secret material).
-- llm_provider_id has no FK so the trail survives disconnect.
CREATE TABLE IF NOT EXISTS llm_provider_audit_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    llm_provider_id UUID NULL,
    action TEXT NOT NULL CHECK (action IN (
        'connected', 'disconnected', 'relogin', 'updated',
        'enabled', 'disabled', 'bound', 'unbound', 'bindings_replaced'
    )),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_llm_provider_audit_tenant_created
    ON llm_provider_audit_events (tenant_id, created_at DESC, id DESC);
