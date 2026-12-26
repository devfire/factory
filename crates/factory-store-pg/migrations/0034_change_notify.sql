-- Issue #263: announce every change a live view or an idle loop waits for.
-- Triggers cover all write paths, including ones added later. Postgres
-- delivers on commit and folds identical payloads within one transaction.

CREATE FUNCTION factory_notify_resource_change() RETURNS TRIGGER AS $$
DECLARE
    changed_tenant UUID;
BEGIN
    IF TG_OP = 'DELETE' THEN
        changed_tenant := OLD.tenant_id;
    ELSE
        changed_tenant := NEW.tenant_id;
    END IF;
    PERFORM pg_notify('factory_events', json_build_object(
        'kind', 'resource',
        'tenant_id', changed_tenant,
        'resource', TG_ARGV[0]
    )::text);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_schedules_notify AFTER INSERT OR UPDATE OR DELETE ON schedules
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('schedule');
CREATE TRIGGER trg_repositories_notify AFTER INSERT OR UPDATE OR DELETE ON repositories
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('repository');
CREATE TRIGGER trg_repository_run_users_notify
    AFTER INSERT OR UPDATE OR DELETE ON repository_run_users
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('repository');
CREATE TRIGGER trg_forge_connections_notify
    AFTER INSERT OR UPDATE OR DELETE ON forge_connections
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('forge_connection');
CREATE TRIGGER trg_llm_providers_notify AFTER INSERT OR UPDATE OR DELETE ON llm_providers
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('llm_provider');
CREATE TRIGGER trg_mcp_servers_notify AFTER INSERT OR UPDATE OR DELETE ON mcp_servers
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('mcp_server');
CREATE TRIGGER trg_skills_notify AFTER INSERT OR UPDATE OR DELETE ON skills
    FOR EACH ROW EXECUTE FUNCTION factory_notify_resource_change('skill');

-- Wakes idle workers only when there is something to claim.
CREATE FUNCTION factory_notify_task_ready() RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('factory_events', '{"kind":"task_ready"}');
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_workflow_tasks_ready_insert AFTER INSERT ON workflow_tasks
    FOR EACH ROW WHEN (NEW.status = 'ready')
    EXECUTE FUNCTION factory_notify_task_ready();
CREATE TRIGGER trg_workflow_tasks_ready_update AFTER UPDATE OF status ON workflow_tasks
    FOR EACH ROW WHEN (NEW.status = 'ready' AND OLD.status IS DISTINCT FROM 'ready')
    EXECUTE FUNCTION factory_notify_task_ready();

-- A finished run frees room under its repository's max_concurrent_runs,
-- including a run that no work item tracks.
CREATE FUNCTION factory_notify_capacity_freed() RETURNS TRIGGER AS $$
BEGIN
    PERFORM pg_notify('factory_events', '{"kind":"capacity_freed"}');
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_workflow_runs_capacity_freed AFTER UPDATE OF status ON workflow_runs
    FOR EACH ROW WHEN (
        NEW.repository_id IS NOT NULL
        AND OLD.status IN ('pending', 'running', 'waiting_approval')
        AND NEW.status NOT IN ('pending', 'running', 'waiting_approval')
    )
    EXECUTE FUNCTION factory_notify_capacity_freed();

-- Live output of running steps. Bounded per attempt by the writer and pruned
-- after the step finishes; the full output is stored with the run artifacts.
CREATE TABLE task_output_chunks (
    run_id UUID NOT NULL REFERENCES workflow_runs(id) ON DELETE CASCADE,
    -- Per-run, allocated under the cursor row lock: commit order is seq order.
    seq BIGINT NOT NULL,
    task_id UUID NOT NULL REFERENCES workflow_tasks(id) ON DELETE CASCADE,
    attempt_id UUID NOT NULL REFERENCES task_attempts(id) ON DELETE CASCADE,
    stream TEXT NOT NULL CHECK (stream IN ('stdout', 'stderr')),
    content TEXT NOT NULL,
    -- Bytes of this attempt's output up to and including this chunk.
    end_offset BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (run_id, seq)
);
CREATE INDEX idx_task_output_chunks_attempt ON task_output_chunks (attempt_id, end_offset);
CREATE INDEX idx_task_output_chunks_created ON task_output_chunks (created_at);

CREATE TABLE run_output_cursors (
    run_id UUID PRIMARY KEY REFERENCES workflow_runs(id) ON DELETE CASCADE,
    next_seq BIGINT NOT NULL
);
