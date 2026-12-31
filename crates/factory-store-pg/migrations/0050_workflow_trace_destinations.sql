-- Issue #561: a run's traces go only to the destinations its workflow names.
-- Runs keep the names they were created with; revisions keep theirs so that a
-- destination still named by a saved workflow cannot be deleted.

-- A name is now a slug that never changes. Existing names are converted once.
UPDATE trace_destinations
SET name = left(ltrim(regexp_replace(lower(name), '[^a-z0-9_-]+', '-', 'g'), '-_'), 64)
WHERE name !~ '^[a-z0-9][a-z0-9_-]{0,63}$';
ALTER TABLE trace_destinations
    ADD CONSTRAINT trace_destinations_name_slug CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,63}$');

ALTER TABLE workflow_runs ADD COLUMN trace_destinations TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE workflow_revisions ADD COLUMN trace_destinations TEXT[] NOT NULL DEFAULT '{}';

-- As in 0044, with the filter on the run's names.
CREATE OR REPLACE FUNCTION factory_queue_trace_export(
    of_tenant UUID, of_run UUID, of_unit TEXT, of_unit_id UUID, due TIMESTAMPTZ
) RETURNS VOID AS $$
    INSERT INTO trace_exports AS e
        (destination_id, unit_id, unit, run_id, tenant_id, next_attempt_at, updated_at)
    SELECT d.id, of_unit_id, of_unit, of_run, of_tenant, due, NOW()
    FROM trace_destinations d
    WHERE d.tenant_id = of_tenant AND d.enabled
      AND d.name = ANY (
          SELECT unnest(r.trace_destinations) FROM workflow_runs r WHERE r.id = of_run
      )
    FOR KEY SHARE OF d SKIP LOCKED
    ON CONFLICT (destination_id, unit_id) DO UPDATE SET
        generation = e.generation + 1,
        status = 'pending',
        attempts = 0,
        next_attempt_at = EXCLUDED.next_attempt_at,
        updated_at = NOW();
$$ LANGUAGE sql;
