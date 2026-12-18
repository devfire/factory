-- Phase 3 (#51): append-only tenant membership audit (login sync, offline grant, admin revocation).
CREATE TABLE IF NOT EXISTS tenant_membership_audit_events (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    target_user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('membership_granted', 'membership_role_changed', 'membership_removed', 'sessions_revoked')),
    role TEXT NULL CHECK (role IS NULL OR role IN ('owner', 'admin', 'member')),
    created_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_membership_audit_tenant_created ON tenant_membership_audit_events (tenant_id, created_at DESC, id DESC);
