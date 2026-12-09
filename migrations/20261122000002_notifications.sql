-- Per-user in-app notifications (review outcomes, ownership transfers).
-- Advisory copies of already-audited state changes; deleting the account
-- cascades its notifications away.
CREATE TABLE IF NOT EXISTS cloud_notifications (
    id UUID PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (char_length(kind) BETWEEN 1 AND 80),
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    body TEXT NOT NULL DEFAULT '' CHECK (char_length(body) <= 1000),
    subject_id UUID,
    is_read BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS cloud_notifications_user_recent_idx
    ON cloud_notifications (user_id, created_at DESC, id DESC);
