-- Issue #255: a failed firing keeps its due occurrence and retries at
-- `retry_at` instead of silently advancing `next_fire_at` to the next cron
-- time. Giving up on an occurrence records a `failed` firing row.
ALTER TABLE schedules ADD COLUMN retry_at TIMESTAMPTZ NULL;

ALTER TABLE schedule_firings DROP CONSTRAINT IF EXISTS schedule_firings_outcome_check;
ALTER TABLE schedule_firings
    ADD CONSTRAINT schedule_firings_outcome_check
    CHECK (outcome IN ('enqueued', 'skipped_overlap', 'skipped_misfire', 'failed'));
