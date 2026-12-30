-- Device-flow approvals are only as fresh as the browser session that
-- signed them: record that session's expiry so the minted CLI session
-- can be capped at it (membership is re-synced only at login, so the
-- approving session's lifetime bounds how stale access can be).
ALTER TABLE oauth_device_codes
    ADD COLUMN IF NOT EXISTS approver_session_expires_at TIMESTAMPTZ NULL;
