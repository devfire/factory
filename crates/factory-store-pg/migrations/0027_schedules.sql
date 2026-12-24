-- Phase 3 (issue #146): durable recurring UTC cron schedules.

CREATE TABLE schedules (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL,
    workflow_id UUID NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    cron_expr TEXT NOT NULL,
    target_ref TEXT NOT NULL DEFAULT 'HEAD',
    prompt TEXT NOT NULL,
    verify_command_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    limits_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    priority SMALLINT NOT NULL DEFAULT 50 CHECK (priority BETWEEN 0 AND 100),
    overlap_policy TEXT NOT NULL CHECK (overlap_policy IN ('skip', 'queue')),
    misfire_policy TEXT NOT NULL CHECK (misfire_policy IN ('fire_once', 'skip')),
    triage_config_json JSONB NOT NULL DEFAULT '{"mode":"none"}'::jsonb,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_by_login TEXT NOT NULL,
    next_fire_at TIMESTAMPTZ NOT NULL,
    last_fired_at TIMESTAMPTZ NULL,
    consecutive_failures INT NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
    last_error TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    archived_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES workflows(tenant_id, id)
);

CREATE UNIQUE INDEX idx_schedules_active_name
    ON schedules (tenant_id, repository_id, name)
    WHERE archived_at IS NULL;

CREATE INDEX idx_schedules_due
    ON schedules (next_fire_at)
    WHERE enabled = true AND archived_at IS NULL;

-- One row per handled occurrence: the database-level double-fire guard.
CREATE TABLE schedule_firings (
    schedule_id UUID NOT NULL,
    scheduled_for TIMESTAMPTZ NOT NULL,
    tenant_id UUID NOT NULL,
    work_item_id UUID NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('enqueued', 'skipped_overlap', 'skipped_misfire')),
    fired_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (schedule_id, scheduled_for),
    FOREIGN KEY (tenant_id, schedule_id) REFERENCES schedules(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_schedule_firings_fired_at ON schedule_firings (fired_at);

ALTER TABLE work_items
    ADD CONSTRAINT work_items_schedule_fk
        FOREIGN KEY (tenant_id, schedule_id) REFERENCES schedules(tenant_id, id);
