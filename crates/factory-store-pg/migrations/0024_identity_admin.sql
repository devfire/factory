-- Issue #227: runtime membership and local-account administration.

-- A disabled local account keeps its memberships but cannot sign in.
ALTER TABLE local_credentials ADD COLUMN disabled_at TIMESTAMPTZ NULL;

-- 'override': an administrator pinned the role of a provider-managed group
-- membership. Login sync keeps the role but still removes the membership once
-- the provider stops reporting it (unlike 'grant').
ALTER TABLE tenant_memberships DROP CONSTRAINT tenant_memberships_source_check;
ALTER TABLE tenant_memberships ADD CONSTRAINT tenant_memberships_source_check
    CHECK (source IN ('provider', 'grant', 'override'));

-- Memberships an administrator removed. Login sync must not recreate them;
-- granting again deletes the row.
CREATE TABLE IF NOT EXISTS tenant_membership_removals (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    removed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);

ALTER TABLE tenant_membership_audit_events
    DROP CONSTRAINT tenant_membership_audit_events_event_type_check;
ALTER TABLE tenant_membership_audit_events
    ADD CONSTRAINT tenant_membership_audit_events_event_type_check
    CHECK (event_type IN (
        'membership_granted', 'membership_role_changed', 'membership_removed',
        'sessions_revoked', 'account_created', 'password_reset', 'password_changed',
        'account_disabled', 'account_enabled'));
