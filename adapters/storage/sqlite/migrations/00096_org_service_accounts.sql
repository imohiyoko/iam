-- M11：Org の管理者によるサービスアカウントの管理（フィーチャー org_service_accounts。ADR 0141）。
-- org_service_accounts は、Org に属するサービスアカウントならどれでもリソースに向けたトークンを取れるか。
-- org_id は、停止を設けた Org の内部 ID（Org の管理者がサービスアカウントを止めたとき）。空なら運営者などによる停止。

-- +goose Up
ALTER TABLE authn_oauth_resources ADD COLUMN org_service_accounts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE authn_suspensions ADD COLUMN org_id TEXT NOT NULL DEFAULT '';
CREATE INDEX authn_service_accounts_org ON authn_service_accounts (realm_id, org_id, id);

-- +goose Down
DROP INDEX authn_service_accounts_org;
ALTER TABLE authn_suspensions DROP COLUMN org_id;
ALTER TABLE authn_oauth_resources DROP COLUMN org_service_accounts;
