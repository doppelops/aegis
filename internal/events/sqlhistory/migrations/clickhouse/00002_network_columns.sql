-- +goose NO TRANSACTION
-- +goose Up
ALTER TABLE {{prefix}}events ADD COLUMN IF NOT EXISTS asn_org String DEFAULT '';
ALTER TABLE {{prefix}}events ADD COLUMN IF NOT EXISTS datacenter Bool DEFAULT false;

-- +goose Down
ALTER TABLE {{prefix}}events DROP COLUMN IF EXISTS datacenter;
ALTER TABLE {{prefix}}events DROP COLUMN IF EXISTS asn_org;
