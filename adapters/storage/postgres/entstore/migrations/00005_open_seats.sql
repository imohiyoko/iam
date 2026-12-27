-- 外していないシートの割り当てを引く索引（所属の見直し。ADR 0131。SQLite の entstore 00005）。

-- +goose Up
CREATE INDEX entitlements_seats_open ON entitlements_seats (realm_id, id) WHERE ends_at IS NULL;

-- +goose Down
DROP INDEX entitlements_seats_open;
