-- PKCE の無い認可要求も受ける機密の連携先（ADR 0167。SQLite の 00100）。

-- +goose Up
ALTER TABLE authn_clients ADD COLUMN pkce_optional BIGINT NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE authn_clients DROP COLUMN pkce_optional;
