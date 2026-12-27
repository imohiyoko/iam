-- IAM の監査ログに送る前の知らせ（送信待ち。ADR 0131）。entitlements の変更と同じトランザクションで残し、送れたら消す。

-- +goose Up
CREATE TABLE entitlements_notices (
    realm_id   TEXT NOT NULL,
    id         TEXT NOT NULL,
    kind       TEXT NOT NULL,
    ref_id     TEXT NOT NULL,
    reason     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE INDEX entitlements_notices_created ON entitlements_notices (created_at, realm_id, id);

-- +goose Down
DROP TABLE entitlements_notices;
