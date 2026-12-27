-- IAM の監査ログに送る前の知らせ（送信待ち。ADR 0131。SQLite の entstore 00006）。

-- +goose Up
CREATE TABLE entitlements_notices (
    realm_id   TEXT COLLATE "C" NOT NULL,
    id         TEXT COLLATE "C" NOT NULL,
    kind       TEXT COLLATE "C" NOT NULL,
    ref_id     TEXT COLLATE "C" NOT NULL,
    reason     TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, id)
);

CREATE INDEX entitlements_notices_created ON entitlements_notices (created_at, realm_id, id);

-- +goose Down
DROP TABLE entitlements_notices;
