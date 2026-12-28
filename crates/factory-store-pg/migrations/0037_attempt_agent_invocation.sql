-- Marks attempts that invoke an agent (omp_yolo) so `max_agent_invocations`
-- counts only agent invocations, not command/publish attempts (issue #302).
-- Pre-existing rows default to false: they predate the distinction and must
-- not retroactively exhaust a run's agent budget.
ALTER TABLE task_attempts
    ADD COLUMN IF NOT EXISTS is_agent_invocation BOOLEAN NOT NULL DEFAULT false;
