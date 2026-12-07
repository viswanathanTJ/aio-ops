-- metrics.db: packed chunks. Every blob is a fixed-size array of f32 LE
-- values (raw) or avg/min/max triples (1m, 1h); NaN marks a missing slot.
CREATE TABLE metric_series (
    id           INTEGER PRIMARY KEY,
    key          TEXT NOT NULL UNIQUE,
    kind         TEXT NOT NULL CHECK (kind IN ('gauge', 'rate')),
    unit         TEXT NOT NULL,
    last_seen_at INTEGER NOT NULL
);

-- 60 slots of 10 s per 600 s chunk (240 bytes).
CREATE TABLE metric_raw (
    series_id   INTEGER NOT NULL,
    chunk_start INTEGER NOT NULL,
    samples     BLOB NOT NULL,
    PRIMARY KEY (series_id, chunk_start)
) WITHOUT ROWID;

-- 60 one-minute aggregates per hour (720 bytes).
CREATE TABLE metric_1m (
    series_id  INTEGER NOT NULL,
    hour_start INTEGER NOT NULL,
    samples    BLOB NOT NULL,
    PRIMARY KEY (series_id, hour_start)
) WITHOUT ROWID;

-- 24 one-hour aggregates per day (288 bytes).
CREATE TABLE metric_1h (
    series_id INTEGER NOT NULL,
    day_start INTEGER NOT NULL,
    samples   BLOB NOT NULL,
    PRIMARY KEY (series_id, day_start)
) WITHOUT ROWID;

-- Created now (spec 7.1), unused until M1e.
CREATE TABLE monitor_hourly (
    monitor_id  TEXT NOT NULL,
    hour_start  INTEGER NOT NULL,
    checks      INTEGER NOT NULL,
    ok          INTEGER NOT NULL,
    latency_avg REAL,
    PRIMARY KEY (monitor_id, hour_start)
) WITHOUT ROWID;
