-- 本人が締め出した端末（フィーチャー takeover_response。ADR 0133。SQLite の 00090）。

-- +goose Up
CREATE TABLE authn_device_blocks (
    id                TEXT COLLATE "C" PRIMARY KEY,
    public_id         TEXT COLLATE "C" NOT NULL,
    realm_id          TEXT COLLATE "C" NOT NULL,
    user_id           TEXT COLLATE "C" NOT NULL,
    lookup            BYTEA NOT NULL,
    device_id         TEXT COLLATE "C" NOT NULL,
    reported_sid      TEXT COLLATE "C" NOT NULL,
    target_started_at TEXT COLLATE "C" NOT NULL,
    created_at        TEXT COLLATE "C" NOT NULL,
    expires_at        TEXT COLLATE "C" NOT NULL,
    UNIQUE (realm_id, public_id),
    UNIQUE (realm_id, user_id, lookup)
);

-- +goose Down
DROP TABLE authn_device_blocks;
