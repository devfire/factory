-- Per-attempt audit trail of the tenant skills mounted into `omp`
-- (`[{"name", "sha256"}]` of each rendered SKILL.md).
ALTER TABLE task_attempts
    ADD COLUMN IF NOT EXISTS skills_json JSONB NOT NULL DEFAULT '[]'::jsonb;
