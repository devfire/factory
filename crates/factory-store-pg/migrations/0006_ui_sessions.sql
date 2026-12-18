-- Shared opaque Web UI sessions for stateless multi-instance deployments.
-- Stores only SHA-256(session_id) (never the raw cookie value) alongside
-- SHA-256(api_key) so removing/rotating a key immediately invalidates its sessions.

CREATE TABLE IF NOT EXISTS ui_sessions (
    token_sha256 TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    api_key_sha256 TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ui_sessions_expires_at
    ON ui_sessions (expires_at);
