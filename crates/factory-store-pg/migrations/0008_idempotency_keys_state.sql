-- Constrain idempotency_keys.state and index the maintenance pruning sweep.
--
-- These originally landed by editing 0001_init.sql in place (1d12dcd), which
-- changed migration 1's SQLx checksum and broke every database that had
-- already applied the original 0001 ("migration 1 was previously applied but
-- has been modified"). 0001 is now restored byte-for-byte; this migration
-- carries the change instead.
--
-- The DO block keeps this a no-op on databases created from the edited 0001,
-- which already have the (identically named) inline CHECK constraint.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'idempotency_keys_state_check'
          AND conrelid = 'idempotency_keys'::regclass
    ) THEN
        ALTER TABLE idempotency_keys
            ADD CONSTRAINT idempotency_keys_state_check
            CHECK (state IN ('in_progress', 'completed'));
    END IF;
END $$;

-- Supports the maintenance sweep's batched pruning of completed and
-- abandoned keys by `created_at` (see maintenance.rs).
CREATE INDEX IF NOT EXISTS idx_idempotency_keys_state_created_at
    ON idempotency_keys (state, created_at);
