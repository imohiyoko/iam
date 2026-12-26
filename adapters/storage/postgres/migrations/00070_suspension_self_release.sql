-- 本人が解除できるきっかけ（ADR 0130。SQLite の 00087）。JSON の文字列の配列。空なら本人は解除できない（既存の行）。

-- +goose Up
ALTER TABLE authn_suspensions ADD COLUMN self_release TEXT COLLATE "C" NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_suspensions DROP COLUMN self_release;
