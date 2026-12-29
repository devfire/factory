-- Record GitHub webhook deliveries refused because the target workflow is
-- archived (or missing) as a distinct ignored outcome (issue #317.7),
-- instead of failing with an unrecorded 404/409.
ALTER TABLE webhook_deliveries
    DROP CONSTRAINT IF EXISTS webhook_deliveries_outcome_check;

ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_outcome_check CHECK (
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
            'rejected_invalid',
            'ignored_workflow_archived'
        )
    );
