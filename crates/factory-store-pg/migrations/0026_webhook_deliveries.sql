-- Issue #146 Phase 2: durable replay-safe webhook delivery log.
-- Primary key deduplicates by (source_scope, delivery_id); unique index
-- deduplicates body replays even when a proxy or attacker rotates delivery_id.
-- Note: `rate_limited` is intentionally excluded so redelivery after cooldown
-- succeeds cleanly without being permanently shadowed.

CREATE TABLE webhook_deliveries (
    source_scope TEXT NOT NULL,
    delivery_id TEXT NOT NULL,
    body_sha256 TEXT NOT NULL,
    event_type TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (
        outcome IN (
            'accepted',
            'deduplicated',
            'ignored_unregistered',
            'ignored_unsupported_host',
            'ignored_unauthorized',
            'ignored_unmatched',
            'ignored_bot',
            'ignored_unsupported',
            'cancelled_queued',
            'rejected_invalid'
        )
    ),
    tenant_id UUID NULL REFERENCES tenants(id) ON DELETE CASCADE,
    work_item_id UUID NULL,
    received_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (source_scope, delivery_id)
);

CREATE UNIQUE INDEX idx_webhook_deliveries_body_replay
    ON webhook_deliveries (source_scope, body_sha256);

CREATE INDEX idx_webhook_deliveries_received_at
    ON webhook_deliveries (received_at ASC);
