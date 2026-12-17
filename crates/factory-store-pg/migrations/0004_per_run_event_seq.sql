-- Per-run event sequence (fixes BIGSERIAL visibility race, #32).
--
-- `run_events.seq` was a global BIGSERIAL: sequences are allocated outside
-- transaction visibility, so a transaction that allocated seq=N but committed
-- after a concurrent transaction with seq=N+1 let `after_seq` consumers
-- advance past N and skip that event forever. Seq is now a per-run counter
-- (`workflow_runs.next_event_seq`) allocated by `push_event_tx` while holding
-- the `workflow_runs` row lock, so allocation order == commit order per run.
--
-- Existing values are kept (no renumbering) so cursors held by in-flight
-- `after_seq`/SSE consumers remain valid: each run's counter resumes at
-- `max(seq) + 1` for that run.

ALTER TABLE workflow_runs
    ADD COLUMN IF NOT EXISTS next_event_seq BIGINT NOT NULL DEFAULT 1;

UPDATE workflow_runs AS r
SET next_event_seq = COALESCE(
        (SELECT MAX(e.seq) + 1 FROM run_events AS e WHERE e.run_id = r.id),
        1
    );

-- The BIGSERIAL sequence is no longer used; the (now orphaned) sequence
-- object is left in place rather than dropped, to avoid DROP OWNED churn.
ALTER TABLE run_events ALTER COLUMN seq DROP DEFAULT;

-- Global `seq` alone is no longer unique: two runs legitimately assign the
-- same per-run seq. The composite key replaces it (and covers the old
-- (run_id, seq) lookup index, which is dropped).
ALTER TABLE run_events DROP CONSTRAINT IF EXISTS run_events_pkey;
ALTER TABLE run_events ADD CONSTRAINT run_events_pkey PRIMARY KEY (run_id, seq);
DROP INDEX IF EXISTS idx_run_events_run_seq;
