-- Store USD costs as exact integer micro-USD (1 USD = 1_000_000 micro-USD)

ALTER TABLE workflow_runs
    ALTER COLUMN cost_usd DROP DEFAULT,
    ALTER COLUMN cost_usd TYPE BIGINT USING ROUND(cost_usd * 1000000)::BIGINT,
    ALTER COLUMN cost_usd SET DEFAULT 0;

ALTER TABLE task_attempts
    ALTER COLUMN cost_usd TYPE BIGINT USING ROUND(cost_usd * 1000000)::BIGINT;
