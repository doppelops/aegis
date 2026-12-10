-- +goose Up
CREATE TABLE {{prefix}}events (
    id      INTEGER PRIMARY KEY,
    ts      INTEGER NOT NULL, -- Unix microseconds, UTC
    kind    TEXT NOT NULL,
    host    TEXT NOT NULL DEFAULT '',
    route   TEXT NOT NULL DEFAULT '',
    ip      TEXT NOT NULL DEFAULT '',
    asn     INTEGER NOT NULL DEFAULT 0,
    country TEXT NOT NULL DEFAULT '',
    ja4     TEXT NOT NULL DEFAULT '',
    action  TEXT NOT NULL DEFAULT '',
    mode    TEXT NOT NULL DEFAULT '',
    score   INTEGER NOT NULL DEFAULT 0,
    reason  TEXT NOT NULL DEFAULT '',
    data    TEXT NOT NULL -- the whole event as JSON
);
CREATE INDEX {{prefix}}events_ts ON {{prefix}}events (ts, id);
CREATE INDEX {{prefix}}events_host_ts ON {{prefix}}events (host, ts);
CREATE TABLE {{prefix}}event_counts (
    minute INTEGER NOT NULL, -- Unix microseconds, UTC, whole minutes
    kind   TEXT NOT NULL,
    host   TEXT NOT NULL DEFAULT '',
    total  INTEGER NOT NULL,
    PRIMARY KEY (minute, kind, host)
);

-- +goose Down
DROP TABLE {{prefix}}event_counts;
DROP TABLE {{prefix}}events;
