-- Phase 1 (issue #146): work intake core — per-repository backlog concurrency,
-- intake rules, prioritised work items, generation-fenced coalesced status
-- outbox, and run-to-work-item synchronization trigger.

ALTER TABLE repositories
    ADD COLUMN max_concurrent_runs INT NOT NULL DEFAULT 1
        CHECK (max_concurrent_runs BETWEEN 1 AND 50);

CREATE TABLE intake_rules (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN (
        'github_issue_labeled',
        'github_issue_assigned',
        'github_issue_comment_mention',
        'github_security_alert',
        'external_source'
    )),
    filter_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    workflow_id UUID NULL,
    target_ref TEXT NOT NULL DEFAULT 'HEAD',
    priority SMALLINT NOT NULL DEFAULT 50 CHECK (priority BETWEEN 0 AND 100),
    prompt_template TEXT NOT NULL DEFAULT '',
    verify_command_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    limits_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    triage_config_json JSONB NOT NULL DEFAULT '{"mode":"none"}'::jsonb,
    created_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    archived_at TIMESTAMPTZ NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES workflows(tenant_id, id)
);

CREATE UNIQUE INDEX idx_intake_rules_active_name
    ON intake_rules (tenant_id, repository_id, name)
    WHERE archived_at IS NULL;

CREATE INDEX idx_intake_rules_repo_trigger
    ON intake_rules (tenant_id, repository_id, trigger_kind)
    WHERE enabled = true AND archived_at IS NULL;

CREATE TABLE work_items (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    repository_id UUID NOT NULL,
    rule_id UUID NULL,
    schedule_id UUID NULL,
    source_id UUID NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN (
        'manual',
        'github_issue',
        'github_security_alert',
        'schedule',
        'linear',
        'jira',
        'sentry',
        'generic_webhook'
    )),
    external_dedup_key TEXT NULL,
    external_id TEXT NULL,
    external_url TEXT NULL,
    external_issue_number BIGINT NULL,
    trigger_comment_id BIGINT NULL,
    status_comment_id BIGINT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    prompt TEXT NOT NULL,
    target_ref TEXT NOT NULL DEFAULT 'HEAD',
    workflow_id UUID NULL,
    verify_command_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    limits_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    priority SMALLINT NOT NULL DEFAULT 50 CHECK (priority BETWEEN 0 AND 100),
    status TEXT NOT NULL CHECK (status IN (
        'pending_triage',
        'triaging',
        'queued',
        'running',
        'waiting_approval',
        'succeeded',
        'failed',
        'timed_out',
        'cancelled',
        'declined'
    )),
    triage_required BOOLEAN NOT NULL DEFAULT false,
    triage_passed BOOLEAN NOT NULL DEFAULT false,
    status_detail TEXT NULL,
    decline_reason TEXT NULL,
    triage_result_json JSONB NULL,
    creator_kind TEXT NOT NULL CHECK (creator_kind IN ('user', 'system')),
    requested_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    requested_by_login TEXT NOT NULL,
    sod_blocked_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    run_id UUID NULL,
    dispatch_attempts INT NOT NULL DEFAULT 0,
    dispatch_error_count INT NOT NULL DEFAULT 0,
    next_dispatch_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, repository_id) REFERENCES repositories(tenant_id, id),
    FOREIGN KEY (tenant_id, workflow_id) REFERENCES workflows(tenant_id, id),
    FOREIGN KEY (tenant_id, rule_id) REFERENCES intake_rules(tenant_id, id),
    FOREIGN KEY (tenant_id, run_id) REFERENCES workflow_runs(tenant_id, id)
);

-- Prevents duplicate concurrent runs for the same external issue/key while active.
CREATE UNIQUE INDEX idx_work_items_active_dedup
    ON work_items (tenant_id, repository_id, external_dedup_key)
    WHERE external_dedup_key IS NOT NULL
      AND status IN ('pending_triage', 'triaging', 'queued', 'running', 'waiting_approval');

CREATE INDEX idx_work_items_backlog
    ON work_items (priority DESC, created_at ASC, id ASC)
    WHERE status = 'queued';

CREATE INDEX idx_work_items_tenant_created
    ON work_items (tenant_id, created_at DESC, id DESC);

-- Active runs per repository (counts manual and backlog runs against backlog dispatch capacity).
CREATE INDEX idx_workflow_runs_active_repo
    ON workflow_runs (tenant_id, repository_id)
    WHERE repository_id IS NOT NULL
      AND status IN ('pending', 'running', 'waiting_approval');

-- workflow_runs already carries UNIQUE (tenant_id, id) from 0012_llm_providers.sql.
ALTER TABLE workflow_runs
    ADD COLUMN work_item_id UUID NULL,
    ADD COLUMN source_issue_json JSONB NULL,
    ADD COLUMN change_request_url TEXT NULL,
    ADD COLUMN sod_blocked_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;

ALTER TABLE workflow_runs
    ADD CONSTRAINT workflow_runs_work_item_fk
        FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id);

-- Coalesced status-reporting outbox: one row per work item, fenced by generation
-- and leased via claim_token + database-clock lease_expires_at.
CREATE TABLE intake_status_outbox (
    work_item_id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    generation BIGINT NOT NULL DEFAULT 1,
    claim_token UUID NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    last_error TEXT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    FOREIGN KEY (tenant_id, work_item_id) REFERENCES work_items(tenant_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_intake_status_outbox_due
    ON intake_status_outbox (next_attempt_at ASC)
    WHERE status = 'pending';

-- Synchronizes linked work_items and the coalesced outbox on EVERY run status or
-- PR URL change (transitions, failures, leases, approvals, maintenance sweeps).
-- Obeys canonical lock order: workflow_runs -> work_items -> intake_status_outbox.
CREATE OR REPLACE FUNCTION sync_work_item_from_run() RETURNS TRIGGER AS $$
DECLARE
    mapped_status TEXT;
    wi_source_kind TEXT;
    wi_issue_number BIGINT;
BEGIN
    mapped_status := CASE NEW.status
        WHEN 'pending' THEN 'running'
        WHEN 'running' THEN 'running'
        WHEN 'waiting_approval' THEN 'waiting_approval'
        WHEN 'succeeded' THEN 'succeeded'
        WHEN 'failed' THEN 'failed'
        WHEN 'timed_out' THEN 'timed_out'
        WHEN 'cancelled' THEN 'cancelled'
        ELSE NULL
    END;

    IF mapped_status IS NULL THEN
        RETURN NEW;
    END IF;

    UPDATE work_items
    SET status = mapped_status,
        status_detail = CASE
            WHEN NEW.status = 'failed' THEN COALESCE(NEW.status_detail_json->>'message', status_detail)
            WHEN NEW.status = 'timed_out' THEN COALESCE(NEW.status_detail_json->>'reason', status_detail)
            ELSE status_detail
        END,
        updated_at = NOW()
    WHERE tenant_id = NEW.tenant_id
      AND id = NEW.work_item_id
      AND run_id = NEW.id
    RETURNING source_kind, external_issue_number
    INTO wi_source_kind, wi_issue_number;

    IF FOUND AND wi_source_kind = 'github_issue' AND wi_issue_number IS NOT NULL THEN
        INSERT INTO intake_status_outbox (
            work_item_id, tenant_id, generation, claim_token, status,
            attempts, next_attempt_at, lease_expires_at, last_error, updated_at
        ) VALUES (
            NEW.work_item_id, NEW.tenant_id, 1, NULL, 'pending',
            0, NOW(), NULL, NULL, NOW()
        )
        ON CONFLICT (work_item_id) DO UPDATE SET
            generation = intake_status_outbox.generation + 1,
            status = 'pending',
            attempts = 0,
            next_attempt_at = LEAST(intake_status_outbox.next_attempt_at, NOW()),
            updated_at = NOW();
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_workflow_runs_sync_work_item
    AFTER UPDATE OF status, change_request_url ON workflow_runs
    FOR EACH ROW
    WHEN (
        NEW.work_item_id IS NOT NULL
        AND (
            OLD.status IS DISTINCT FROM NEW.status
            OR OLD.change_request_url IS DISTINCT FROM NEW.change_request_url
        )
    )
    EXECUTE FUNCTION sync_work_item_from_run();
