-- Issue #202: snapshot pages find runs by definition hash, however old.
CREATE INDEX IF NOT EXISTS idx_workflow_runs_tenant_sha_created_at
    ON workflow_runs (tenant_id, workflow_sha256, created_at DESC);
