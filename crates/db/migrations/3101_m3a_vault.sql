-- M3a (spec §6.1): the Vault core tables. References only M0 tables (settings)
-- and tables created here. Never edit after merge.

CREATE TABLE vault_meta (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    state         TEXT NOT NULL CHECK (state IN ('not_set_up', 'needs_recovery_kit', 'ready')),
    mode          TEXT NOT NULL CHECK (mode IN ('auto', 'passphrase')),
    mk_id         TEXT NOT NULL,
    sk_id         TEXT NOT NULL,
    mk_verifier   BLOB NOT NULL,
    recovery_kit_at INTEGER,
    created_at    INTEGER NOT NULL
);

CREATE TABLE vault_keyring (
    slot       TEXT NOT NULL CHECK (slot IN ('unlock', 'passphrase', 'recovery')),
    key_kind   TEXT NOT NULL CHECK (key_kind IN ('mk', 'sk')),
    key_id     TEXT NOT NULL,
    wrapped    BLOB NOT NULL,
    kdf        TEXT,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    PRIMARY KEY (slot, key_kind, key_id)
);

CREATE TABLE vault_projects (
    id          TEXT PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('server_app', 'external')),
    app_ref     TEXT,
    policy      TEXT NOT NULL,
    created_at  INTEGER NOT NULL,
    archived_at INTEGER
);

CREATE TABLE vault_environments (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES vault_projects(id),
    slug       TEXT NOT NULL,
    position   INTEGER NOT NULL,
    -- Soft delete: value history keeps pointing here. Adding the slug again
    -- revives this row (one row per slug).
    removed_at INTEGER,
    UNIQUE (project_id, slug)
);

CREATE TABLE vault_keys (
    id               TEXT PRIMARY KEY,
    project_id       TEXT NOT NULL REFERENCES vault_projects(id),
    name             TEXT NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('secret', 'plain')),
    exposure         TEXT NOT NULL CHECK (exposure IN ('public', 'server_only')),
    revealable       BOOLEAN NOT NULL DEFAULT 0 CHECK (revealable IN (0, 1)),
    rotate_after_days INTEGER,
    note             TEXT CHECK (note IS NULL OR length(note) <= 200),
    created_at       INTEGER NOT NULL,
    created_by       TEXT NOT NULL,
    deleted_at       INTEGER,
    CHECK (kind = 'secret' OR revealable = 0)
);

CREATE UNIQUE INDEX vault_keys_live_name
    ON vault_keys(project_id, name) WHERE deleted_at IS NULL;

CREATE TABLE vault_values (
    id                    TEXT PRIMARY KEY,
    key_id                TEXT NOT NULL REFERENCES vault_keys(id),
    env_id                TEXT REFERENCES vault_environments(id),
    version               INTEGER NOT NULL,
    ciphertext            BLOB NOT NULL,
    wrapped_dek           BLOB NOT NULL,
    mk_id                 TEXT NOT NULL,
    fp                    BLOB NOT NULL,
    is_empty              BOOLEAN NOT NULL DEFAULT 0 CHECK (is_empty IN (0, 1)),
    is_placeholder        BOOLEAN NOT NULL DEFAULT 0 CHECK (is_placeholder IN (0, 1)),
    tombstone             BOOLEAN NOT NULL DEFAULT 0 CHECK (tombstone IN (0, 1)),
    source                TEXT NOT NULL
        CHECK (source IN ('ui', 'cli', 'import', 'restore', 'rotate', 'connector_import')),
    restored_from_version INTEGER,
    created_at            INTEGER NOT NULL,
    created_by            TEXT NOT NULL
);

-- UNIQUE(key_id, env_id, version) with NULL = shared: a plain UNIQUE treats
-- NULLs as distinct, so the shared layer is keyed through COALESCE.
CREATE UNIQUE INDEX vault_values_version
    ON vault_values(key_id, COALESCE(env_id, ''), version);

CREATE TABLE vault_targets (
    id          TEXT PRIMARY KEY,
    project_id  TEXT NOT NULL REFERENCES vault_projects(id),
    env_id      TEXT NOT NULL REFERENCES vault_environments(id),
    kind        TEXT NOT NULL CHECK (kind IN ('server_env', 'machine', 'android', 'web')),
    name        TEXT NOT NULL,
    app_env_ref TEXT,
    pullable    BOOLEAN NOT NULL DEFAULT 0 CHECK (pullable IN (0, 1)),
    delivery    TEXT NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE vault_key_targets (
    key_id    TEXT NOT NULL REFERENCES vault_keys(id),
    target_id TEXT NOT NULL REFERENCES vault_targets(id),
    delivery  TEXT NOT NULL CHECK (delivery IN ('env', 'file')),
    PRIMARY KEY (key_id, target_id)
);

-- Defence in depth for spec §7.2; the API checks first.
CREATE TRIGGER vault_key_targets_exposure_ins
BEFORE INSERT ON vault_key_targets
WHEN (SELECT exposure FROM vault_keys WHERE id = NEW.key_id) = 'server_only'
 AND (SELECT kind FROM vault_targets WHERE id = NEW.target_id) IN ('android', 'web')
BEGIN
    SELECT RAISE(ABORT, 'server_only_to_client');
END;

CREATE TRIGGER vault_keys_exposure_upd
BEFORE UPDATE OF exposure ON vault_keys
WHEN NEW.exposure = 'server_only'
 AND EXISTS (
    SELECT 1 FROM vault_key_targets kt
    JOIN vault_targets t ON t.id = kt.target_id
    WHERE kt.key_id = NEW.id AND t.kind IN ('android', 'web')
 )
BEGIN
    SELECT RAISE(ABORT, 'server_only_to_client');
END;

CREATE TRIGGER vault_key_targets_exposure_upd
BEFORE UPDATE OF key_id, target_id ON vault_key_targets
WHEN (SELECT exposure FROM vault_keys WHERE id = NEW.key_id) = 'server_only'
 AND (SELECT kind FROM vault_targets WHERE id = NEW.target_id) IN ('android', 'web')
BEGIN
    SELECT RAISE(ABORT, 'server_only_to_client');
END;

CREATE TRIGGER vault_targets_kind_upd
BEFORE UPDATE OF kind ON vault_targets
WHEN NEW.kind IN ('android', 'web')
 AND EXISTS (
    SELECT 1 FROM vault_key_targets kt
    JOIN vault_keys k ON k.id = kt.key_id
    WHERE kt.target_id = NEW.id AND k.exposure = 'server_only'
 )
BEGIN
    SELECT RAISE(ABORT, 'server_only_to_client');
END;

CREATE TABLE vault_imports (
    id         TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES vault_projects(id),
    source     TEXT NOT NULL,
    original   BLOB NOT NULL,
    key_count  INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    created_by TEXT NOT NULL
);

CREATE INDEX vault_imports_created ON vault_imports(created_at);

-- owner_kind has no CHECK list: every OwnerKind::as_str() value must fit.
CREATE TABLE vault_system_secrets (
    id            TEXT PRIMARY KEY,
    owner_kind    TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    field         TEXT NOT NULL,
    version       INTEGER NOT NULL,
    ciphertext    BLOB NOT NULL,
    wrapped_dek   BLOB NOT NULL,
    sk_id         TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    created_by    TEXT NOT NULL,
    superseded_at INTEGER,
    UNIQUE (owner_kind, owner_id, field, version)
);

INSERT OR IGNORE INTO settings (key, value) VALUES
    ('vault.rotation_default_days', '365'),
    ('vault.reveal_alert', 'true');
