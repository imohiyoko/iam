-- 本人の入れる Org の一覧を受け取れる連携先（POST /oauth2/orgs。ADR 0143）。

-- +goose Up
ALTER TABLE authn_clients ADD COLUMN org_listing INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE authn_clients DROP COLUMN org_listing;
