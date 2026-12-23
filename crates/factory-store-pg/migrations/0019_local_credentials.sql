-- Local username/password login (no external IdP): one credential row per
-- local user. The identity itself lives in `identities` with
-- provider='local' and external_subject = normalized username, so the
-- personal-tenant/session machinery is shared with OAuth logins.
-- Only the Argon2id PHC hash is stored, never the plaintext password.
CREATE TABLE IF NOT EXISTS local_credentials (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);
