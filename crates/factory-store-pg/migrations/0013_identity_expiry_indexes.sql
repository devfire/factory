-- Index expires_at on transient OAuth tables so
-- purge_identity_transients does not seq-scan + sort on every tick.
CREATE INDEX IF NOT EXISTS idx_oauth_auth_requests_expires_at
    ON oauth_auth_requests (expires_at);

CREATE INDEX IF NOT EXISTS idx_oauth_device_codes_expires_at
    ON oauth_device_codes (expires_at);
