-- Record which redirect_uri the stored OAuth client was registered for
-- and whether it came from dynamic client registration (issue #520).
-- A stored client may be reused only when the current callback URL
-- equals the recorded one; pre-existing rows default to absent/false.
ALTER TABLE mcp_oauth_auth_requests
    ADD COLUMN IF NOT EXISTS redirect_uri TEXT NULL,
    ADD COLUMN IF NOT EXISTS dynamically_registered BOOLEAN NOT NULL DEFAULT false;
