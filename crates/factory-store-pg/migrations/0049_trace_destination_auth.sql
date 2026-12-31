-- Issue #558: destinations that authenticate with a supplied credential.

ALTER TABLE trace_destinations
    ADD COLUMN auth_type TEXT NOT NULL DEFAULT 'signed_token'
        CHECK (auth_type IN ('signed_token', 'basic', 'headers')),
    -- Names only, so they can be shown.
    ADD COLUMN header_names TEXT[] NOT NULL DEFAULT '{}',
    -- HPKE ciphertext; only workers hold a key that opens it.
    ADD COLUMN credential BYTEA,
    ADD COLUMN credential_key_id TEXT,
    ALTER COLUMN issuer DROP NOT NULL,
    ADD CONSTRAINT trace_destinations_auth CHECK (
        (auth_type = 'signed_token') = (issuer IS NOT NULL)
        AND (auth_type = 'signed_token') = (credential IS NULL)
        AND (credential IS NULL) = (credential_key_id IS NULL)
    );
