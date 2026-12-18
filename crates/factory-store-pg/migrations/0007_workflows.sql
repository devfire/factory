-- First-class revisioned workflow definitions with soft-delete (archived_at).

CREATE TABLE IF NOT EXISTS workflows (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    latest_revision INT NOT NULL CHECK (latest_revision >= 1),
    archived_at TIMESTAMPTZ NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

-- Active workflow names are unique; archiving a workflow frees its name for reuse.
CREATE UNIQUE INDEX IF NOT EXISTS workflows_name_active_key
    ON workflows (name)
    WHERE archived_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_workflows_active_updated_at
    ON workflows (updated_at DESC, id ASC)
    WHERE archived_at IS NULL;

CREATE TABLE IF NOT EXISTS workflow_revisions (
    workflow_id UUID NOT NULL REFERENCES workflows(id) ON DELETE RESTRICT,
    revision INT NOT NULL CHECK (revision >= 1),
    workflow_yaml TEXT NOT NULL,
    workflow_sha256 TEXT NOT NULL,
    layout_json JSONB NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (workflow_id, revision)
);

ALTER TABLE workflow_runs
    ADD COLUMN IF NOT EXISTS workflow_id UUID NULL,
    ADD COLUMN IF NOT EXISTS workflow_revision INT NULL CHECK (workflow_revision IS NULL OR workflow_revision >= 1),
    ADD CONSTRAINT workflow_runs_workflow_ref_pair
        CHECK ((workflow_id IS NULL) = (workflow_revision IS NULL)),
    -- Composite FK: (workflow_id, workflow_revision) must name an existing
    -- revision, not just any workflow. MATCH SIMPLE still allows both-NULL
    -- (inline runs), so the pair CHECK above remains required for half-NULL.
    ADD CONSTRAINT workflow_runs_workflow_revision_ref
        FOREIGN KEY (workflow_id, workflow_revision)
        REFERENCES workflow_revisions(workflow_id, revision) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS idx_workflow_runs_workflow_id
    ON workflow_runs (workflow_id, created_at DESC)
    WHERE workflow_id IS NOT NULL;
