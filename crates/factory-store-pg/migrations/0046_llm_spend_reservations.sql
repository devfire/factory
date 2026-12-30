-- Issue #524: per-attempt spend-ceiling reservations. At step start the
-- worker reserves the step's budget clamp against each in-scope
-- connection's spend ceiling so parallel steps cannot each spend the
-- whole remainder. Active rows (settled_at IS NULL) count against the
-- ceiling alongside spent_micros_usd; the reservation is settled at
-- attempt end (record_attempt_spend), on pre-flight failure, or by the
-- maintenance sweep once the attempt is no longer running (lease
-- reclaim / crash).

CREATE TABLE IF NOT EXISTS llm_spend_reservations (
    attempt_id UUID NOT NULL REFERENCES task_attempts(id) ON DELETE CASCADE,
    connection_id UUID NOT NULL REFERENCES llm_providers(id) ON DELETE CASCADE,
    reserved_micros_usd BIGINT NOT NULL CHECK (reserved_micros_usd >= 0),
    settled_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (attempt_id, connection_id)
);
CREATE INDEX IF NOT EXISTS idx_llm_spend_reservations_connection_active
    ON llm_spend_reservations (connection_id) WHERE settled_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_llm_spend_reservations_attempt
    ON llm_spend_reservations (attempt_id) WHERE settled_at IS NULL;
