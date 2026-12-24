-- Initial task-oriented schema for Dark Software Factory (Option A: active-active multi-instance ready)

CREATE TABLE IF NOT EXISTS workflow_runs (
    id UUID PRIMARY KEY,
    workflow_name TEXT NOT NULL,
    workflow_yaml TEXT NOT NULL,
    workflow_sha256 TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    prompt TEXT NOT NULL,
    -- Set for runs against a registered repository (FK added once
    -- `repositories` exists), with its environment snapshotted.
    repository_id UUID NULL,
    environment_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Login of whoever started the run, for commit and PR attribution.
    requested_by TEXT NOT NULL,
    verify_command_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    model TEXT,
    status TEXT NOT NULL,
    status_detail_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    limits_json JSONB NOT NULL,
    transitions_count INT NOT NULL DEFAULT 0,
    active_seconds BIGINT NOT NULL DEFAULT 0,
    cost_usd DOUBLE PRECISION NOT NULL DEFAULT 0.0,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    wall_clock_deadline_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workflow_runs_created_at ON workflow_runs (created_at DESC);

CREATE TABLE IF NOT EXISTS workspace_revisions (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    repo_url TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    revision_ref TEXT NOT NULL,
    parent_revision_id UUID REFERENCES workspace_revisions(id),
    created_by_task_id UUID,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workspace_revisions_run_id ON workspace_revisions (run_id);

CREATE TABLE IF NOT EXISTS workflow_tasks (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    parent_task_id UUID REFERENCES workflow_tasks(id),
    branch_id TEXT,
    state_name TEXT NOT NULL,
    visit_index INT NOT NULL DEFAULT 1,
    status TEXT NOT NULL,
    idempotency_policy TEXT NOT NULL,
    input_revision_id UUID REFERENCES workspace_revisions(id),
    output_revision_id UUID REFERENCES workspace_revisions(id),
    input_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    output_json JSONB,
    lease_owner TEXT,
    lease_epoch BIGINT NOT NULL DEFAULT 0,
    lease_expires_at TIMESTAMPTZ,
    last_heartbeat_at TIMESTAMPTZ,
    next_run_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_workflow_tasks_claim
    ON workflow_tasks (status, created_at, id)
    WHERE status = 'ready';

CREATE INDEX IF NOT EXISTS idx_workflow_tasks_run_id ON workflow_tasks (run_id, created_at);

CREATE TABLE IF NOT EXISTS task_dependencies (
    task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    depends_on_task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    join_mode TEXT NOT NULL DEFAULT 'all',
    PRIMARY KEY (task_id, depends_on_task_id)
);

CREATE TABLE IF NOT EXISTS task_attempts (
    id UUID PRIMARY KEY,
    task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    attempt_number INT NOT NULL,
    external_execution_id TEXT NOT NULL,
    status TEXT NOT NULL,
    exit_code INT,
    cost_usd DOUBLE PRECISION,
    error_kind TEXT,
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_task_attempts_task_id ON task_attempts (task_id, attempt_number);

CREATE TABLE IF NOT EXISTS artifacts (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    logical_path TEXT NOT NULL,
    content_type TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INT NOT NULL,
    body BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_artifacts_run_id ON artifacts (run_id, created_at);

CREATE TABLE IF NOT EXISTS approval_requests (
    id UUID PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    plan_artifact_id UUID NOT NULL REFERENCES artifacts(id),
    plan_sha256 TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    workflow_sha256 TEXT NOT NULL,
    prompt TEXT NOT NULL,
    status TEXT NOT NULL,
    reviewer TEXT,
    feedback TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_run_pending
    ON approval_requests (run_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS run_events (
    seq BIGSERIAL PRIMARY KEY,
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    task_id UUID REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_run_events_run_seq ON run_events (run_id, seq);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope TEXT NOT NULL,
    key TEXT NOT NULL,
    request_fingerprint TEXT NOT NULL,
    state TEXT NOT NULL,
    response_json JSONB,
    lease_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (scope, key)
);
