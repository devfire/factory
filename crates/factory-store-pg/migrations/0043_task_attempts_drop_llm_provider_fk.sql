-- Issue #448: deleting an LLM provider connection while a step uses it
-- caused `record_attempt_finished` to fail with SQLSTATE 23503 (foreign
-- key violation) when writing `task_attempts.llm_provider_id`. That
-- prevented the finished, paid step from committing.
-- Drop the inline FK from 0012 (auto-named, so introspect pg_constraint
-- just like 0036 did for `run_llm_providers`). Dropping the FK also
-- preserves historical spend attribution on `task_attempts` after
-- disconnect, matching `run_llm_providers` and `llm_provider_audit_events`.
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'task_attempts'::regclass
          AND contype = 'f'
          AND pg_get_constraintdef(oid) LIKE '%llm_providers%'
    LOOP
        EXECUTE format(
            'ALTER TABLE task_attempts DROP CONSTRAINT %I', r.conname
        );
    END LOOP;
END
$$;
