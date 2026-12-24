-- Issue #197: record who set a membership. Login sync owns 'provider' rows;
-- 'grant' rows come from `factory tenant grant`, and sync leaves them alone in
-- group tenants. Earlier grants cannot be told apart and count as 'provider'.
ALTER TABLE tenant_memberships
    ADD COLUMN source TEXT NOT NULL DEFAULT 'provider'
        CHECK (source IN ('provider', 'grant'));
