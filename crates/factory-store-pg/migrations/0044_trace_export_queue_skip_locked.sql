-- Issue #508: deleting a trace destination could abort a concurrent run
-- or attempt transaction with a foreign-key violation.
--
-- `factory_queue_trace_export` runs inside the transaction that ends an
-- attempt or a run. Its `SELECT` over `trace_destinations` took no lock,
-- so while a `DELETE` of a destination was uncommitted the row was still
-- visible, the `INSERT INTO trace_exports` proceeded, and its foreign-key
-- check then blocked on the deleting transaction (which also cascades over
-- every outbox row of the destination) and failed with 23503 when it
-- committed, rolling back the whole business transaction.
--
-- `FOR KEY SHARE OF d SKIP LOCKED` skips a destination being deleted:
-- normal updates take `FOR NO KEY UPDATE`, which does not conflict with a
-- key-share lock, so only a delete (which needs the stronger lock) is
-- skipped.
CREATE OR REPLACE FUNCTION factory_queue_trace_export(
    of_tenant UUID, of_run UUID, of_unit TEXT, of_unit_id UUID, due TIMESTAMPTZ
) RETURNS VOID AS $$
    INSERT INTO trace_exports AS e
        (destination_id, unit_id, unit, run_id, tenant_id, next_attempt_at, updated_at)
    SELECT d.id, of_unit_id, of_unit, of_run, of_tenant, due, NOW()
    FROM trace_destinations d
    WHERE d.tenant_id = of_tenant AND d.enabled
    FOR KEY SHARE OF d SKIP LOCKED
    ON CONFLICT (destination_id, unit_id) DO UPDATE SET
        generation = e.generation + 1,
        status = 'pending',
        attempts = 0,
        next_attempt_at = EXCLUDED.next_attempt_at,
        updated_at = NOW();
$$ LANGUAGE sql;
