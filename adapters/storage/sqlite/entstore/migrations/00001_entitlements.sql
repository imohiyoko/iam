-- 課金のプラン・Org の写し・利用権・シートの割り当て（entitlements。ADR 0131）。
-- IAM の表とは別のマイグレーション（版の表 entitlements_goose_db_version）で、別の DB にも置ける。ほかの表と外部キーを持たない。

-- +goose Up
CREATE TABLE entitlements_plans (
    realm_id  TEXT NOT NULL,
    id        TEXT NOT NULL,
    service   TEXT NOT NULL,
    name      TEXT NOT NULL,
    features  TEXT NOT NULL, -- JSON の文字列の配列
    limits    TEXT NOT NULL, -- JSON のオブジェクト（名前 → 上限）
    org_kinds TEXT NOT NULL, -- JSON の文字列の配列
    seat_mode TEXT NOT NULL,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE TABLE entitlements_orgs (
    realm_id TEXT NOT NULL,
    id       TEXT NOT NULL,
    kind     TEXT NOT NULL,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE TABLE entitlements_entitlements (
    realm_id       TEXT NOT NULL,
    id             TEXT NOT NULL,
    org_id         TEXT NOT NULL,
    plan_id        TEXT NOT NULL,
    seats          INTEGER NOT NULL,
    source         TEXT NOT NULL,
    source_ref     TEXT NOT NULL,
    payer_org_id   TEXT NOT NULL,
    starts_at      TEXT NOT NULL,
    ends_at        TEXT,
    status         TEXT NOT NULL,
    suspend_reason TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE INDEX entitlements_entitlements_org ON entitlements_entitlements (realm_id, org_id, created_at);

CREATE TABLE entitlements_seats (
    realm_id       TEXT NOT NULL,
    id             TEXT NOT NULL,
    entitlement_id TEXT NOT NULL,
    user_id        TEXT NOT NULL,
    starts_at      TEXT NOT NULL,
    ends_at        TEXT,
    end_reason     TEXT NOT NULL,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE INDEX entitlements_seats_entitlement ON entitlements_seats (realm_id, entitlement_id, starts_at);

-- +goose Down
DROP TABLE entitlements_seats;
DROP TABLE entitlements_entitlements;
DROP TABLE entitlements_orgs;
DROP TABLE entitlements_plans;
