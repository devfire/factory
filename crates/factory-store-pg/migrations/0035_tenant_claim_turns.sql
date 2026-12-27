-- When each tenant was last given a worker slot, so claiming can take turns.
-- A sequence rather than a timestamp: replica clocks may disagree.
CREATE SEQUENCE IF NOT EXISTS tenant_claim_turn_seq;

CREATE TABLE IF NOT EXISTS tenant_claim_turns (
    tenant_id UUID PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    turn BIGINT NOT NULL
);
