-- M4a (backup): destinations, repositories, plans, runs and the snapshot
-- cache (spec 2026-12-06 §7.2). Times are unix seconds, ids are ULIDs. Enum
-- columns carry CHECKs. The only rows seeded are the self plan (§8.3); the
-- default local destination is created by the server, never by SQL (§8.5).

CREATE TABLE backup_destinations (
    id               TEXT PRIMARY KEY,
    provider         TEXT NOT NULL
        CHECK (provider IN ('local', 's3', 'sftp', 'webdav', 'gdrive', 'dropbox', 'onedrive')),
    label            TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 128),
    account_hint     TEXT,
    config           TEXT NOT NULL DEFAULT '{}',
    secret_fields    TEXT NOT NULL DEFAULT '[]',
    is_default_local BOOLEAN NOT NULL DEFAULT 0 CHECK (is_default_local IN (0, 1)),
    auth_state       TEXT NOT NULL DEFAULT 'ok' CHECK (auth_state IN ('ok', 'expired', 'error')),
    auth_error       TEXT,
    created_by       TEXT NOT NULL,
    created_at       INTEGER NOT NULL,
    CHECK (is_default_local = 0 OR provider = 'local')
);

-- At most one default local destination.
CREATE UNIQUE INDEX backup_destinations_one_default_local
    ON backup_destinations (is_default_local) WHERE is_default_local = 1;

CREATE TABLE backup_repos (
    id              TEXT PRIMARY KEY,
    destination_id  TEXT NOT NULL UNIQUE REFERENCES backup_destinations (id) ON DELETE CASCADE,
    repo_id         TEXT,
    format_version  INTEGER,
    initialised_at  INTEGER,
    last_check_at   INTEGER,
    last_check_ok   BOOLEAN CHECK (last_check_ok IS NULL OR last_check_ok IN (0, 1)),
    last_prune_at   INTEGER,
    size_bytes      INTEGER,
    locked_by_job   TEXT
);

CREATE TABLE backup_plans (
    id                  TEXT PRIMARY KEY,
    name                TEXT NOT NULL UNIQUE
        CHECK (length(name) BETWEEN 1 AND 63
               AND name GLOB '[a-z0-9]*'
               AND name NOT GLOB '*[^a-z0-9-]*'),
    kind                TEXT NOT NULL CHECK (kind IN ('user', 'self', 'adhoc')),
    app_ref             TEXT,
    protects_production BOOLEAN NOT NULL DEFAULT 0 CHECK (protects_production IN (0, 1)),
    enabled             BOOLEAN NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    schedule_kind       TEXT NOT NULL CHECK (schedule_kind IN ('cron', 'changed')),
    cron                TEXT,
    interval_min        INTEGER CHECK (interval_min IS NULL OR interval_min BETWEEN 5 AND 1440),
    timezone            TEXT NOT NULL DEFAULT 'UTC',
    keep_last           INTEGER NOT NULL DEFAULT 0 CHECK (keep_last >= 0),
    keep_daily          INTEGER NOT NULL DEFAULT 0 CHECK (keep_daily >= 0),
    keep_weekly         INTEGER NOT NULL DEFAULT 0 CHECK (keep_weekly >= 0),
    keep_monthly        INTEGER NOT NULL DEFAULT 0 CHECK (keep_monthly >= 0),
    keep_within_days    INTEGER CHECK (keep_within_days IS NULL OR keep_within_days >= 0),
    stop_containers     BOOLEAN NOT NULL DEFAULT 0 CHECK (stop_containers IN (0, 1)),
    next_run_at         INTEGER,
    created_by          TEXT NOT NULL,
    updated_at          INTEGER NOT NULL
);

CREATE TABLE backup_plan_sources (
    id       TEXT PRIMARY KEY,
    plan_id  TEXT NOT NULL REFERENCES backup_plans (id) ON DELETE CASCADE,
    kind     TEXT NOT NULL CHECK (kind IN ('db', 'volume', 'path', 'self')),
    ref      TEXT NOT NULL DEFAULT '{}',
    excludes TEXT NOT NULL DEFAULT '[]',
    label    TEXT NOT NULL
);

CREATE INDEX backup_plan_sources_plan ON backup_plan_sources (plan_id);

CREATE TABLE backup_plan_destinations (
    plan_id        TEXT NOT NULL REFERENCES backup_plans (id) ON DELETE CASCADE,
    destination_id TEXT NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    enabled        BOOLEAN NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    PRIMARY KEY (plan_id, destination_id)
);

CREATE TABLE backup_runs (
    id           TEXT PRIMARY KEY,
    plan_id      TEXT NOT NULL REFERENCES backup_plans (id) ON DELETE CASCADE,
    trigger      TEXT NOT NULL
        CHECK (trigger IN ('schedule', 'changed', 'manual', 'cli', 'pre_deploy', 'pre_restore', 'restore_test')),
    requested_by TEXT,
    state        TEXT NOT NULL DEFAULT 'queued'
        CHECK (state IN ('queued', 'running', 'succeeded', 'partial', 'failed', 'skipped', 'cancelled')),
    skip_reason  TEXT,
    queued_at    INTEGER NOT NULL,
    started_at   INTEGER,
    ended_at     INTEGER,
    bytes_new    INTEGER,
    bytes_total  INTEGER,
    files        INTEGER,
    error        TEXT CHECK (error IS NULL OR length(error) <= 2048),
    agent_job_id TEXT
);

CREATE INDEX backup_runs_state ON backup_runs (state, queued_at);
CREATE INDEX backup_runs_plan ON backup_runs (plan_id, queued_at);

CREATE TABLE backup_run_destinations (
    run_id         TEXT NOT NULL REFERENCES backup_runs (id) ON DELETE CASCADE,
    destination_id TEXT NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    state          TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'running', 'ok', 'failed', 'skipped')),
    snapshot_id    TEXT,
    bytes_new      INTEGER,
    duration_ms    INTEGER,
    error          TEXT,
    PRIMARY KEY (run_id, destination_id)
);

-- A cache of repository snapshots, refreshed after each run and on "Refresh".
CREATE TABLE backup_snapshots (
    id             TEXT PRIMARY KEY,
    destination_id TEXT NOT NULL REFERENCES backup_destinations (id) ON DELETE CASCADE,
    restic_id      TEXT NOT NULL CHECK (length(restic_id) = 64 AND restic_id NOT GLOB '*[^0-9a-f]*'),
    plan_id        TEXT REFERENCES backup_plans (id) ON DELETE SET NULL,
    run_id         TEXT REFERENCES backup_runs (id) ON DELETE SET NULL,
    time           INTEGER NOT NULL,
    paths          TEXT NOT NULL DEFAULT '[]',
    tags           TEXT NOT NULL DEFAULT '[]',
    bytes_total    INTEGER,
    bytes_new      INTEGER,
    files          INTEGER,
    error_count    INTEGER NOT NULL DEFAULT 0 CHECK (error_count >= 0),
    pinned         BOOLEAN NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
    keep_until     INTEGER,
    forgotten_at   INTEGER,
    UNIQUE (destination_id, restic_id)
);

CREATE INDEX backup_snapshots_plan ON backup_snapshots (plan_id, time);

-- The self plan (spec §8.3): daily 02:15 UTC, keep 7 daily / 4 weekly / 6 monthly.
INSERT INTO backup_plans (
    id, name, kind, enabled, schedule_kind, cron, timezone,
    keep_last, keep_daily, keep_weekly, keep_monthly, created_by, updated_at
) VALUES (
    '000000000000000000000000S1', 'aio-ops-self', 'self', 1, 'cron', '15 2 * * *', 'UTC',
    0, 7, 4, 6, 'system', CAST(strftime('%s', 'now') AS INTEGER)
);

INSERT INTO backup_plan_sources (id, plan_id, kind, ref, excludes, label)
VALUES ('000000000000000000000000S2', '000000000000000000000000S1', 'self', '{}', '[]', 'AIO Ops data');
