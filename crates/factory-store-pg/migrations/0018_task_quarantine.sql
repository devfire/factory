-- Queue rows that cannot be decoded are set aside for a while instead of
-- blocking the head of the claim queue (issue #120). The task stays `ready`,
-- so a newer replica can still run it once the window passes.
ALTER TABLE workflow_tasks
    ADD COLUMN IF NOT EXISTS quarantined_until TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS quarantine_error TEXT;
