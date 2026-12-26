-- 停止の適用範囲（ADR 0130）。JSON の {"clients": [...], "namespaces": [...]}。空なら全体（既存の行）。

-- +goose Up
ALTER TABLE authn_suspensions ADD COLUMN scope TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_suspensions DROP COLUMN scope;
