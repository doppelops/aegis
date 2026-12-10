-- +goose Up
ALTER TABLE {{prefix}}events ADD COLUMN asn_org TEXT NOT NULL DEFAULT '';
ALTER TABLE {{prefix}}events ADD COLUMN datacenter BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE {{prefix}}events DROP COLUMN datacenter;
ALTER TABLE {{prefix}}events DROP COLUMN asn_org;
