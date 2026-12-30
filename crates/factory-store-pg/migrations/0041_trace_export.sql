-- Issue #267: OTLP trace export.

-- No credential column: requests carry short-lived tokens signed in memory.
CREATE TABLE trace_destinations (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    -- Never updated: a token must not stay valid at an address left behind.
    endpoint TEXT NOT NULL,
    issuer TEXT NOT NULL,
    capture_content BOOLEAN NOT NULL DEFAULT FALSE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_success_at TIMESTAMPTZ,
    last_error_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE trace_signing_keys (
    kid UUID PRIMARY KEY,
    public_key BYTEA NOT NULL CHECK (octet_length(public_key) = 32),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_trace_signing_keys_expiry ON trace_signing_keys (expires_at);

-- One row per destination and unit: an attempt with its leaf spans, or a
-- run's run, state-visit and approval spans.
CREATE TABLE trace_exports (
    destination_id UUID NOT NULL REFERENCES trace_destinations(id) ON DELETE CASCADE,
    unit_id UUID NOT NULL,
    unit TEXT NOT NULL CHECK (unit IN ('attempt', 'run')),
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    tenant_id UUID NOT NULL,
    -- Raised when data arrives, so a send in flight does not settle the row.
    generation BIGINT NOT NULL DEFAULT 1,
    claim_token UUID,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'delivered', 'dead_letter')),
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL,
    lease_expires_at TIMESTAMPTZ,
    first_sent_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (destination_id, unit_id)
);
CREATE INDEX idx_trace_exports_due ON trace_exports (destination_id, next_attempt_at)
    WHERE status = 'pending';
CREATE INDEX idx_trace_exports_unit ON trace_exports (unit_id);
CREATE INDEX idx_trace_exports_run ON trace_exports (run_id);
CREATE INDEX idx_trace_exports_dead ON trace_exports (destination_id)
    WHERE status = 'dead_letter';

CREATE FUNCTION factory_queue_trace_export(
    of_tenant UUID, of_run UUID, of_unit TEXT, of_unit_id UUID, due TIMESTAMPTZ
) RETURNS VOID AS $$
    INSERT INTO trace_exports AS e
        (destination_id, unit_id, unit, run_id, tenant_id, next_attempt_at, updated_at)
    SELECT d.id, of_unit_id, of_unit, of_run, of_tenant, due, NOW()
    FROM trace_destinations d
    WHERE d.tenant_id = of_tenant AND d.enabled
    ON CONFLICT (destination_id, unit_id) DO UPDATE SET
        generation = e.generation + 1,
        status = 'pending',
        attempts = 0,
        next_attempt_at = EXCLUDED.next_attempt_at,
        updated_at = NOW();
$$ LANGUAGE sql;

-- Sends a queued or delivered unit again, keeping the delay of one not yet due.
CREATE FUNCTION factory_resend_trace_export(of_unit_id UUID) RETURNS VOID AS $$
    UPDATE trace_exports SET
        generation = generation + 1,
        next_attempt_at = CASE WHEN status = 'pending' THEN next_attempt_at ELSE NOW() END,
        attempts = CASE WHEN status = 'pending' THEN attempts ELSE 0 END,
        status = 'pending',
        updated_at = NOW()
    WHERE unit_id = of_unit_id;
$$ LANGUAGE sql;

-- Covers the sweeper, cancel and deadline paths too. The worker makes the row
-- due at once when the attempt's data is stored; the delay only matters if it
-- died.
CREATE FUNCTION factory_queue_attempt_export() RETURNS TRIGGER AS $$
BEGIN
    PERFORM factory_queue_trace_export(
        r.tenant_id, r.id, 'attempt', NEW.id, NOW() + INTERVAL '60 seconds'
    )
    FROM workflow_tasks t JOIN workflow_runs r ON r.id = t.run_id
    WHERE t.id = NEW.task_id;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_task_attempts_trace_export AFTER UPDATE OF status ON task_attempts
    FOR EACH ROW WHEN (OLD.status = 'running' AND NEW.status <> 'running')
    EXECUTE FUNCTION factory_queue_attempt_export();

-- Spend recorded after the attempt closed changes its unattributed item.
CREATE FUNCTION factory_resend_attempt_export() RETURNS TRIGGER AS $$
BEGIN
    PERFORM factory_resend_trace_export(NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_task_attempts_trace_spend AFTER UPDATE OF cost_usd ON task_attempts
    FOR EACH ROW WHEN (OLD.status <> 'running' AND NEW.cost_usd IS DISTINCT FROM OLD.cost_usd)
    EXECUTE FUNCTION factory_resend_attempt_export();

CREATE FUNCTION factory_queue_run_export() RETURNS TRIGGER AS $$
BEGIN
    PERFORM factory_queue_trace_export(NEW.tenant_id, NEW.id, 'run', NEW.id, NOW());
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_workflow_runs_trace_export AFTER UPDATE OF status ON workflow_runs
    FOR EACH ROW WHEN (
        OLD.status IS DISTINCT FROM NEW.status
        AND NEW.status NOT IN ('pending', 'running', 'waiting_approval')
    )
    EXECUTE FUNCTION factory_queue_run_export();

CREATE FUNCTION factory_notify_trace_export() RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('factory_events', '{"kind":"trace_export"}');
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_trace_exports_due AFTER INSERT OR UPDATE OF next_attempt_at ON trace_exports
    FOR EACH ROW WHEN (NEW.status = 'pending')
    EXECUTE FUNCTION factory_notify_trace_export();
CREATE TRIGGER trg_trace_destinations_enabled AFTER UPDATE OF enabled ON trace_destinations
    FOR EACH ROW WHEN (NEW.enabled AND NOT OLD.enabled)
    EXECUTE FUNCTION factory_notify_trace_export();

CREATE TRIGGER trg_trace_destinations_notify
    AFTER INSERT OR UPDATE OR DELETE ON trace_destinations
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('trace_destination');
