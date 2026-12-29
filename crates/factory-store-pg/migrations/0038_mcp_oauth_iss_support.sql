-- Record at discovery whether the AS returns an iss parameter on the
-- callback (RFC 9207; issue #309). A callback whose iss differs from the
-- recorded issuer, or that omits iss when support was advertised, is refused.
-- Pre-existing rows default to NULL (unknown): legacy logins keep working.
ALTER TABLE mcp_oauth_auth_requests
    ADD COLUMN IF NOT EXISTS authorization_response_iss_parameter_supported BOOLEAN NULL;
