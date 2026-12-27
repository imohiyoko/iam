-- サービスアカウントの枠（ADR 0147。SQLite の entstore 00007）。今のプランはサービスアカウントに開かない（machine_access 'none'）、
-- 今のシートは人のもの。

-- +goose Up
ALTER TABLE entitlements_plans ADD COLUMN machine_access TEXT COLLATE "C" NOT NULL DEFAULT 'none';
ALTER TABLE entitlements_plans ADD COLUMN machine_features TEXT COLLATE "C" NOT NULL DEFAULT '[]'; -- JSON の文字列の配列
ALTER TABLE entitlements_plans ADD COLUMN machine_included BIGINT; -- NULL は連携先の設定
ALTER TABLE entitlements_entitlements ADD COLUMN machine_seats BIGINT NOT NULL DEFAULT 0;
ALTER TABLE entitlements_seats ADD COLUMN holder_type TEXT COLLATE "C" NOT NULL DEFAULT 'user';

-- +goose Down
ALTER TABLE entitlements_seats DROP COLUMN holder_type;
ALTER TABLE entitlements_entitlements DROP COLUMN machine_seats;
ALTER TABLE entitlements_plans DROP COLUMN machine_included;
ALTER TABLE entitlements_plans DROP COLUMN machine_features;
ALTER TABLE entitlements_plans DROP COLUMN machine_access;
