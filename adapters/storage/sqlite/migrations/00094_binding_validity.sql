-- M12：付与と Group の所属の有効期間（ADR 0138）。NULL の側には制限が無い。

-- +goose Up
ALTER TABLE authz_role_bindings ADD COLUMN valid_from TEXT;
ALTER TABLE authz_role_bindings ADD COLUMN valid_until TEXT;
ALTER TABLE authz_group_members ADD COLUMN valid_from TEXT;
ALTER TABLE authz_group_members ADD COLUMN valid_until TEXT;

-- +goose Down
ALTER TABLE authz_group_members DROP COLUMN valid_until;
ALTER TABLE authz_group_members DROP COLUMN valid_from;
ALTER TABLE authz_role_bindings DROP COLUMN valid_until;
ALTER TABLE authz_role_bindings DROP COLUMN valid_from;
