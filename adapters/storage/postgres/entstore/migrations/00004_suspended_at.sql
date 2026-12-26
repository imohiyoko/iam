-- 一時停止の始まりの時刻と、期限の来た利用権を引く索引（ADR 0131 の実装 5。SQLite の entstore 00004）。

-- +goose Up
ALTER TABLE entitlements_entitlements ADD COLUMN suspended_at TEXT COLLATE "C";

CREATE INDEX entitlements_entitlements_open ON entitlements_entitlements (status, realm_id, id);

-- +goose Down
DROP INDEX entitlements_entitlements_open;
ALTER TABLE entitlements_entitlements DROP COLUMN suspended_at;
