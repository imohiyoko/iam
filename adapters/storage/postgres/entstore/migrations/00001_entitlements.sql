-- 課金のプラン・Org の写し・利用権・シートの割り当て（entitlements。ADR 0131。SQLite の entstore 00001）。
-- IAM の表とは別のマイグレーション（版の表 entitlements_goose_db_version）で、別の DB にも置ける。ほかの表と外部キーを持たない。

-- +goose Up
CREATE TABLE entitlements_plans (
    realm_id  TEXT COLLATE "C" NOT NULL,
    id        TEXT COLLATE "C" NOT NULL,
    service   TEXT COLLATE "C" NOT NULL,
    name      TEXT COLLATE "C" NOT NULL,
    features  TEXT COLLATE "C" NOT NULL, -- JSON の文字列の配列
    limits    TEXT COLLATE "C" NOT NULL, -- JSON のオブジェクト（名前 → 上限）
    org_kinds TEXT COLLATE "C" NOT NULL, -- JSON の文字列の配列
    seat_mode TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, id)
);

CREATE TABLE entitlements_orgs (
    realm_id TEXT COLLATE "C" NOT NULL,
    id       TEXT COLLATE "C" NOT NULL,
    kind     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, id)
);

CREATE TABLE entitlements_entitlements (
    realm_id       TEXT COLLATE "C" NOT NULL,
    id             TEXT COLLATE "C" NOT NULL,
    org_id         TEXT COLLATE "C" NOT NULL,
    plan_id        TEXT COLLATE "C" NOT NULL,
    seats          BIGINT NOT NULL,
    source         TEXT COLLATE "C" NOT NULL,
    source_ref     TEXT COLLATE "C" NOT NULL,
    payer_org_id   TEXT COLLATE "C" NOT NULL,
    starts_at      TEXT COLLATE "C" NOT NULL,
    ends_at        TEXT COLLATE "C",
    status         TEXT COLLATE "C" NOT NULL,
    suspend_reason TEXT COLLATE "C" NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, id)
);

CREATE INDEX entitlements_entitlements_org ON entitlements_entitlements (realm_id, org_id, created_at);

CREATE TABLE entitlements_seats (
    realm_id       TEXT COLLATE "C" NOT NULL,
    id             TEXT COLLATE "C" NOT NULL,
    entitlement_id TEXT COLLATE "C" NOT NULL,
    user_id        TEXT COLLATE "C" NOT NULL,
    starts_at      TEXT COLLATE "C" NOT NULL,
    ends_at        TEXT COLLATE "C",
    end_reason     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, id)
);

CREATE INDEX entitlements_seats_entitlement ON entitlements_seats (realm_id, entitlement_id, starts_at);

-- +goose Down
DROP TABLE entitlements_seats;
DROP TABLE entitlements_entitlements;
DROP TABLE entitlements_orgs;
DROP TABLE entitlements_plans;
