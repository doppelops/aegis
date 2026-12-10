-- +goose Up
-- MySQL 8.0+ and MariaDB 10.6+. Times are UTC DATETIME(6). Indexed text is VARCHAR (Aegis cuts a
-- longer host to 255 characters); the rest is TEXT. id is AUTO_INCREMENT, so InnoDB needs it to
-- lead an index of its own.
CREATE TABLE {{prefix}}events (
    id      BIGINT NOT NULL AUTO_INCREMENT,
    ts      DATETIME(6) NOT NULL,
    kind    VARCHAR(64) NOT NULL,
    host    VARCHAR(255) NOT NULL DEFAULT '',
    route   TEXT NOT NULL,
    ip      VARCHAR(45) NOT NULL DEFAULT '',
    asn     BIGINT NOT NULL DEFAULT 0,
    country VARCHAR(8) NOT NULL DEFAULT '',
    ja4     TEXT NOT NULL,
    action  VARCHAR(32) NOT NULL DEFAULT '',
    mode    VARCHAR(32) NOT NULL DEFAULT '',
    score   INT NOT NULL DEFAULT 0,
    reason  TEXT NOT NULL,
    data    JSON NOT NULL,
    PRIMARY KEY (ts, id),
    KEY {{prefix}}events_id (id),
    KEY {{prefix}}events_host_ts (host, ts)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
CREATE TABLE {{prefix}}event_counts (
    minute DATETIME(6) NOT NULL,
    kind   VARCHAR(64) NOT NULL,
    host   VARCHAR(255) NOT NULL DEFAULT '',
    total  BIGINT NOT NULL,
    PRIMARY KEY (minute, kind, host)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- +goose Down
DROP TABLE {{prefix}}event_counts;
DROP TABLE {{prefix}}events;
