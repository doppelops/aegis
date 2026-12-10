-- +goose Up
-- No key leaves out ts, so the table can become a TimescaleDB hypertable as is (ADR-0014).
CREATE TABLE {{prefix}}events (
    id      BIGINT GENERATED ALWAYS AS IDENTITY,
    ts      TIMESTAMPTZ NOT NULL,
    kind    TEXT NOT NULL,
    host    TEXT NOT NULL DEFAULT '',
    route   TEXT NOT NULL DEFAULT '',
    ip      TEXT NOT NULL DEFAULT '',
    asn     BIGINT NOT NULL DEFAULT 0,
    country TEXT NOT NULL DEFAULT '',
    ja4     TEXT NOT NULL DEFAULT '',
    action  TEXT NOT NULL DEFAULT '',
    mode    TEXT NOT NULL DEFAULT '',
    score   INTEGER NOT NULL DEFAULT 0,
    reason  TEXT NOT NULL DEFAULT '',
    data    JSONB NOT NULL,
    PRIMARY KEY (ts, id)
);
CREATE INDEX {{prefix}}events_host_ts ON {{prefix}}events (host, ts);
CREATE TABLE {{prefix}}event_counts (
    minute TIMESTAMPTZ NOT NULL,
    kind   TEXT NOT NULL,
    host   TEXT NOT NULL DEFAULT '',
    total  BIGINT NOT NULL,
    PRIMARY KEY (minute, kind, host)
);

-- +goose Down
DROP TABLE {{prefix}}event_counts;
DROP TABLE {{prefix}}events;
