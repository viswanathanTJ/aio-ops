-- Observation events (M1a). Defaults for the event store live in code, so no
-- settings rows are seeded.
CREATE TABLE events (
    id            INTEGER PRIMARY KEY,
    ts            INTEGER NOT NULL,
    kind          TEXT NOT NULL,
    subject       TEXT NOT NULL,
    severity_hint TEXT NOT NULL CHECK (severity_hint IN ('info', 'warning', 'critical')),
    data          TEXT NOT NULL
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_kind_id ON events(kind, id);
