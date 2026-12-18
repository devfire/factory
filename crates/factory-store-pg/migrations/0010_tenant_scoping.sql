-- Phase-2 tenant data scoping (see docs/spec-multi-tenancy-identity.md):
-- every workflow, revision, and run belongs to exactly one tenant, enforced
-- by composite FKs in the database rather than query filters alone.
-- Actor FK columns are nullable and populated going forward; the legacy
-- TEXT actor columns remain immutable login snapshots for historical rows.

-- Fixed id seeded by 0009_identity.sql.
--   '00000000-0000-4000-8000-000000000001'::uuid

ALTER TABLE workflows
    ADD COLUMN IF NOT EXISTS tenant_id UUID NULL,
    ADD COLUMN IF NOT EXISTS created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE workflow_revisions
    ADD COLUMN IF NOT EXISTS tenant_id UUID NULL,
    ADD COLUMN IF NOT EXISTS created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE workflow_runs
    ADD COLUMN IF NOT EXISTS tenant_id UUID NULL,
    ADD COLUMN IF NOT EXISTS created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE approval_requests
    ADD COLUMN IF NOT EXISTS reviewer_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;

-- Backfill: the legacy tenant owns every pre-existing row. Revisions take
-- their tenant from the parent workflow; runs likewise when they reference
-- a saved workflow, else legacy.
UPDATE workflows
SET tenant_id = '00000000-0000-4000-8000-000000000001'
WHERE tenant_id IS NULL;

UPDATE workflow_revisions r
SET tenant_id = w.tenant_id
FROM workflows w
WHERE r.workflow_id = w.id AND r.tenant_id IS NULL;

UPDATE workflow_runs
SET tenant_id = '00000000-0000-4000-8000-000000000001'
WHERE tenant_id IS NULL;

ALTER TABLE workflows
    ALTER COLUMN tenant_id SET NOT NULL,
    ADD CONSTRAINT workflows_tenant_id_ref
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT,
    ADD CONSTRAINT workflows_tenant_id_key UNIQUE (tenant_id, id);

ALTER TABLE workflow_revisions
    ALTER COLUMN tenant_id SET NOT NULL,
    ADD CONSTRAINT workflow_revisions_tenant_id_ref
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT,
    ADD CONSTRAINT workflow_revisions_tenant_workflow_revision_key
        UNIQUE (tenant_id, workflow_id, revision),
    -- A revision's tenant must equal its parent workflow's tenant.
    ADD CONSTRAINT workflow_revisions_tenant_workflow_ref
        FOREIGN KEY (tenant_id, workflow_id) REFERENCES workflows(tenant_id, id) ON DELETE RESTRICT;

-- Active-name uniqueness is now per tenant.
DROP INDEX IF EXISTS workflows_name_active_key;
CREATE UNIQUE INDEX IF NOT EXISTS workflows_name_active_tenant_key
    ON workflows (tenant_id, name)
    WHERE archived_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_workflows_tenant_active_updated_at
    ON workflows (tenant_id, updated_at DESC, id ASC)
    WHERE archived_at IS NULL;

ALTER TABLE workflow_runs
    ALTER COLUMN tenant_id SET NOT NULL,
    ADD CONSTRAINT workflow_runs_tenant_id_ref
        FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE RESTRICT;

-- Replace the (workflow_id, workflow_revision) FK with a composite tenant
-- FK: a run can never reference another tenant's workflow revision.
-- MATCH SIMPLE still allows the both-NULL inline pair; the pair CHECK from
-- 0007 remains required for half-NULL rows.
ALTER TABLE workflow_runs
    DROP CONSTRAINT IF EXISTS workflow_runs_workflow_revision_ref,
    ADD CONSTRAINT workflow_runs_tenant_workflow_revision_ref
        FOREIGN KEY (tenant_id, workflow_id, workflow_revision)
        REFERENCES workflow_revisions(tenant_id, workflow_id, revision) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant_created_at
    ON workflow_runs (tenant_id, created_at DESC);

DROP INDEX IF EXISTS idx_workflow_runs_workflow_id;
CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant_workflow_created_at
    ON workflow_runs (tenant_id, workflow_id, created_at DESC)
    WHERE workflow_id IS NOT NULL;
