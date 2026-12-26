-- セッションの端末と、ログインの系列の始まり（ADR 0133。SQLite の 00089）。

-- +goose Up
ALTER TABLE authn_sessions ADD COLUMN device_id TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE authn_sessions ADD COLUMN lineage_started_at TEXT COLLATE "C";
UPDATE authn_sessions SET lineage_started_at = authenticated_at;

-- +goose Down
ALTER TABLE authn_sessions DROP COLUMN lineage_started_at;
ALTER TABLE authn_sessions DROP COLUMN device_id;
