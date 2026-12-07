-- Scaffold (contracts §a.1): system secrets kept by the LocalSealedStore stub
-- until the vault takes over. One row per (owner, field, version).
CREATE TABLE sealed_secrets (
    owner_kind TEXT,
    owner_id   TEXT,
    field      TEXT,
    version    INTEGER,
    sealed     BLOB NOT NULL,
    format     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (owner_kind, owner_id, field, version)
);

CREATE INDEX sealed_secrets_owner ON sealed_secrets(owner_kind, owner_id);
