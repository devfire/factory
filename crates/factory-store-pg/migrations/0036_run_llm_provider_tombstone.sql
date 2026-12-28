-- Issue #327: deleting an LLM provider connection cascaded
-- `run_llm_providers`, erasing the only record that a run had been bound
-- to it. The worker then saw an unbound run and billed the deployment's
-- global env keys, unbounded by the connection's spend ceiling.
-- Drop the provider FK so the snapshot row survives deletion as a
-- tombstone (id + kind preserved); `fetch_run_connections` surfaces it
-- as a disabled connection and credential resolution fails closed.
-- The constraint was declared inline in 0012 (auto-named), so drop by
-- introspection rather than by guessed name.
DO $$
DECLARE r RECORD;
BEGIN
    FOR r IN
        SELECT conname
        FROM pg_constraint
        WHERE conrelid = 'run_llm_providers'::regclass
          AND contype = 'f'
          AND pg_get_constraintdef(oid) LIKE '%llm_providers%'
    LOOP
        EXECUTE format(
            'ALTER TABLE run_llm_providers DROP CONSTRAINT %I', r.conname
        );
    END LOOP;
END
$$;
