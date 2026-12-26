-- セッションの端末と、ログインの系列の始まり（ADR 0133）。
-- device_id は端末の公開 ID（authn_known_devices。分からなければ空）。lineage_started_at は系列の最初のログインの時刻で、
-- ID の入れ替えや再ログインで系列を引き継いでも変わらない。既存の行は最後に本人確認した時刻で埋める。

-- +goose Up
ALTER TABLE authn_sessions ADD COLUMN device_id TEXT NOT NULL DEFAULT '';
ALTER TABLE authn_sessions ADD COLUMN lineage_started_at TEXT;
UPDATE authn_sessions SET lineage_started_at = authenticated_at;

-- +goose Down
ALTER TABLE authn_sessions DROP COLUMN lineage_started_at;
ALTER TABLE authn_sessions DROP COLUMN device_id;
