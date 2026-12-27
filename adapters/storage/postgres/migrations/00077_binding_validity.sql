-- M12：付与と Group の所属の有効期間（ADR 0138。SQLite の 00094）。

-- +goose Up
ALTER TABLE authz_role_bindings ADD COLUMN valid_from TEXT COLLATE "C";
ALTER TABLE authz_role_bindings ADD COLUMN valid_until TEXT COLLATE "C";
ALTER TABLE authz_group_members ADD COLUMN valid_from TEXT COLLATE "C";
ALTER TABLE authz_group_members ADD COLUMN valid_until TEXT COLLATE "C";

-- +goose Down
ALTER TABLE authz_group_members DROP COLUMN valid_until;
ALTER TABLE authz_group_members DROP COLUMN valid_from;
ALTER TABLE authz_role_bindings DROP COLUMN valid_until;
ALTER TABLE authz_role_bindings DROP COLUMN valid_from;
