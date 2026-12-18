-- Multi-tenant identity core: users, external identities, tenants,
-- memberships, sessions, and transient OAuth state
-- (see docs/spec-multi-tenancy-identity.md). Factory owns tenant rows;
-- the identity provider owns membership truth, synced at login.

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL
);

-- PK is the immutable external subject; external_login is a mutable
-- display snapshot only and stays NULL for identities created by the
-- offline grant before their first login.
CREATE TABLE IF NOT EXISTS identities (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    external_login TEXT NULL,
    PRIMARY KEY (provider, external_subject)
);

-- kind is extensible text ('personal' | 'group' | 'legacy') with no CHECK.
-- slug is an immutable, globally unique routing key generated once at
-- creation. Personal and legacy tenants have no external source.
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY,
    kind TEXT NOT NULL,
    display_name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    source_provider TEXT NULL,
    source_external_group_id TEXT NULL
);

-- A group tenant is linked to at most one external group.
CREATE UNIQUE INDEX IF NOT EXISTS tenants_source_key
    ON tenants (source_provider, source_external_group_id)
    WHERE source_provider IS NOT NULL;

CREATE TABLE IF NOT EXISTS tenant_memberships (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    synced_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);

CREATE TABLE IF NOT EXISTS sessions (
    token_sha256 TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('browser', 'cli')),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
    ON sessions (expires_at);

CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions (user_id);

-- Transient PKCE state (10 min); the row is deleted atomically on callback.
CREATE TABLE IF NOT EXISTS oauth_auth_requests (
    state_sha256 TEXT PRIMARY KEY,
    code_verifier TEXT NOT NULL,
    next TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

-- Device-flow codes (RFC 8628). user_id/tenant_id stay NULL until a
-- browser approval marks the row authorized; no session token is stored
-- here -- a session row is created on the first successful poll.
CREATE TABLE IF NOT EXISTS oauth_device_codes (
    device_code_sha256 TEXT PRIMARY KEY,
    user_code TEXT NOT NULL UNIQUE,
    user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    tenant_id UUID NULL REFERENCES tenants(id) ON DELETE SET NULL,
    interval_secs INT NOT NULL DEFAULT 5,
    next_poll_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    authorized_at TIMESTAMPTZ NULL,
    consumed_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL
);

-- Seed the legacy tenant that owns all pre-existing rows (migration 0010
-- backfills tenant_id from it). Its fixed id keeps that backfill trivial.
INSERT INTO tenants (id, kind, display_name, slug, source_provider, source_external_group_id)
VALUES ('00000000-0000-4000-8000-000000000001', 'legacy', 'Legacy', 'legacy', NULL, NULL)
ON CONFLICT DO NOTHING;

-- Replaced by sessions above.
DROP TABLE IF EXISTS ui_sessions;
