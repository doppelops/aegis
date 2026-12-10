-- +goose NO TRANSACTION
-- +goose Up
-- Every event is kept (no counts table): counts are GROUP BY toStartOfMinute(ts). Retention is the
-- table TTL, which Aegis sets from events.history.keep after migrating (keep 0: left alone).
CREATE TABLE IF NOT EXISTS {{prefix}}events (
    ts      DateTime64(6, 'UTC'),
    kind    LowCardinality(String),
    host    String,
    route   LowCardinality(String),
    ip      String,
    asn     Int64,
    country LowCardinality(String),
    ja4     String,
    action  LowCardinality(String),
    mode    LowCardinality(String),
    score   Int64,
    reason  String,
    data    String -- the whole event as JSON
) ENGINE = MergeTree
PARTITION BY toYYYYMMDD(ts)
ORDER BY (ts, kind, host);

-- +goose Down
DROP TABLE IF EXISTS {{prefix}}events;
