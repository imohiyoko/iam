-- 本人が締め出した端末（フィーチャー takeover_response。ADR 0133）。締め出しはアカウントと端末の組み合わせだけ。
-- lookup は端末の Cookie のブラインドインデックス（authn_known_devices と同じ値）。

-- +goose Up
CREATE TABLE authn_device_blocks (
    id                TEXT PRIMARY KEY,
    public_id         TEXT NOT NULL,
    realm_id          TEXT NOT NULL,
    user_id           TEXT NOT NULL,
    lookup            BLOB NOT NULL,
    device_id         TEXT NOT NULL,
    reported_sid      TEXT NOT NULL,
    target_started_at TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    expires_at        TEXT NOT NULL,
    UNIQUE (realm_id, public_id),
    UNIQUE (realm_id, user_id, lookup)
) STRICT;

-- +goose Down
DROP TABLE authn_device_blocks;
