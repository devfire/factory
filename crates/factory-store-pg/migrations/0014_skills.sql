-- Skills (SKILL.md): tenant-scoped skill definitions, content-addressed
-- blobs, and per-run immutable snapshots. `skill_blobs` rows are shared by
-- content hash and pruned by a bounded orphan sweep (see
-- `PgStore::prune_skill_blobs`) once neither a skill nor a run snapshot
-- references them, so deletions never leak storage.

CREATE TABLE IF NOT EXISTS skill_blobs (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, sha256)
);
CREATE INDEX IF NOT EXISTS idx_skill_blobs_tenant_created_at
    ON skill_blobs (tenant_id, created_at);

CREATE TABLE IF NOT EXISTS skills (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    blob_id UUID NOT NULL,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, blob_id) REFERENCES skill_blobs(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_skills_tenant_name
    ON skills (tenant_id, name);

-- Immutable per-run captures: a snapshot row keeps its own copy of the
-- skill content, so later skill edits/deletes never rewrite run history.
-- Deliberately no FK to `skills`: deleting a skill must not delete the
-- snapshots that already captured it. The blob FK is RESTRICT so the
-- orphan sweep can never remove a blob a snapshot still references.
CREATE TABLE IF NOT EXISTS run_skills (
    tenant_id UUID NOT NULL,
    run_id UUID NOT NULL,
    skill_id UUID NOT NULL,
    blob_id UUID NOT NULL,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, run_id, skill_id),
    FOREIGN KEY (tenant_id, run_id)
        REFERENCES workflow_runs(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, blob_id)
        REFERENCES skill_blobs(tenant_id, id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_run_skills_run
    ON run_skills (tenant_id, run_id);
