-- +goose Up
ALTER TABLE {{prefix}}events ADD COLUMN asn_org VARCHAR(128) NOT NULL DEFAULT '',
    ADD COLUMN datacenter BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE {{prefix}}events DROP COLUMN datacenter,
    DROP COLUMN asn_org;
