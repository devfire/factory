-- Phase 2 partial indexes for lock-free active-active maintenance sweeps

CREATE INDEX IF NOT EXISTS idx_workflow_tasks_lease_expiry
    ON workflow_tasks (lease_expires_at)
    WHERE status = 'running';

CREATE INDEX IF NOT EXISTS idx_workflow_tasks_retry_due
    ON workflow_tasks (next_run_at)
    WHERE status = 'retry_scheduled';

CREATE INDEX IF NOT EXISTS idx_approval_requests_pending_expiry
    ON approval_requests (expires_at)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_workflow_runs_deadline
    ON workflow_runs (wall_clock_deadline_at)
    WHERE status IN ('pending', 'running', 'waiting_approval');
