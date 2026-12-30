-- The orphan-blob prune probe (`PRUNE` in `PgStore::prune_skill_blobs`)
-- and the RESTRICT FK checks on blob deletion look up referencing rows by
-- `blob_id`. Without these indexes every probe scans every `skills` /
-- `run_skills` row of the tenant, and a sweep runs whenever any lease,
-- retry, approval, or deadline is next due.
CREATE INDEX IF NOT EXISTS idx_skills_tenant_blob_id
    ON skills (tenant_id, blob_id);
CREATE INDEX IF NOT EXISTS idx_run_skills_tenant_blob_id
    ON run_skills (tenant_id, blob_id);
