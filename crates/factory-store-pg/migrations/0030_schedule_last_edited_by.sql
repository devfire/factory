-- Issue #241: record who last changed the run-defining fields of a schedule,
-- so separation of duties blocks the author of the instructions that run.
ALTER TABLE schedules
    ADD COLUMN last_edited_by_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL;
