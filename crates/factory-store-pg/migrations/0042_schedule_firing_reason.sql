-- Issue #447: record why a schedule firing was failed or skipped so
-- operators can inspect recent outcomes even after a later firing succeeds.
ALTER TABLE schedule_firings ADD COLUMN reason TEXT NULL;

CREATE INDEX idx_schedule_firings_schedule_recent
    ON schedule_firings (tenant_id, schedule_id, fired_at DESC, scheduled_for DESC);
