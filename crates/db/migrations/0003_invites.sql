CREATE TABLE invites (
    id         TEXT PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    role       TEXT NOT NULL CHECK (role IN ('operator', 'viewer')),
    email      TEXT,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    user_id    TEXT REFERENCES users(id) ON DELETE CASCADE,
    used_at    INTEGER
);

CREATE INDEX invites_user ON invites(user_id);
