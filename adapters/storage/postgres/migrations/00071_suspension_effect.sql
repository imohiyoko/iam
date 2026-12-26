-- 停止の効き方（ADR 0130。SQLite の 00088）。空なら止める（既存の行）、flag なら印だけ。

-- +goose Up
ALTER TABLE authn_suspensions ADD COLUMN effect TEXT COLLATE "C" NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_suspensions DROP COLUMN effect;
