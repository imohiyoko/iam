-- 本人の入れる Org の一覧を受け取れる連携先（POST /oauth2/orgs。ADR 0143）（SQLite の 00097）。

-- +goose Up
ALTER TABLE authn_clients ADD COLUMN org_listing BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE authn_clients DROP COLUMN org_listing;
