-- Per-user API keys for the in-backend signer endpoints. Only the SHA-256
-- hex digest of each key is stored; the plaintext is shown once at creation.
-- Keys authenticate signer calls only, never the wider Cloud API.
CREATE TABLE IF NOT EXISTS cloud_user_api_keys (
    id UUID PRIMARY KEY,
    owner_user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    label TEXT NOT NULL CHECK (char_length(label) BETWEEN 1 AND 120),
    key_hash TEXT NOT NULL UNIQUE CHECK (char_length(key_hash) = 64),
    prefix TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS cloud_user_api_keys_owner_idx
    ON cloud_user_api_keys (owner_user_id, revoked_at, created_at DESC);
