-- +goose Up
ALTER TABLE {{prefix}}events ADD COLUMN asn_org TEXT NOT NULL DEFAULT '';
ALTER TABLE {{prefix}}events ADD COLUMN datacenter INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE {{prefix}}events DROP COLUMN datacenter;
ALTER TABLE {{prefix}}events DROP COLUMN asn_org;
