-- PKCE の無い認可要求も受ける機密の連携先（ADR 0168）。

-- +goose Up
ALTER TABLE authn_clients ADD COLUMN pkce_optional INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE authn_clients DROP COLUMN pkce_optional;
