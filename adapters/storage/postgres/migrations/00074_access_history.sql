-- 本人に見せるアクセス履歴（フィーチャー access_history。ADR 0132。SQLite の 00091）。

-- +goose Up
CREATE TABLE authn_access_history (
    id          TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    realm_id    TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    seq         BIGINT NOT NULL UNIQUE,
    kind        TEXT COLLATE "C" NOT NULL,
    sid         TEXT COLLATE "C" NOT NULL,
    client_id   TEXT COLLATE "C" NOT NULL,
    proxy       BIGINT NOT NULL,
    unusual     BIGINT NOT NULL,
    data        BYTEA NOT NULL,
    occurred_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX authn_access_history_user ON authn_access_history (realm_id, user_id, seq);
CREATE INDEX authn_access_history_session ON authn_access_history (realm_id, user_id, sid, kind, seq);
CREATE INDEX authn_access_history_occurred ON authn_access_history (occurred_at);

-- 監査ログを読んだ位置（1 行だけ）。
CREATE TABLE authn_access_history_position (
    id       BIGINT NOT NULL PRIMARY KEY CHECK (id = 1),
    next     BIGINT NOT NULL,
    fail_seq BIGINT NOT NULL,
    failures BIGINT NOT NULL
);

-- +goose Down
DROP TABLE authn_access_history_position;
DROP TABLE authn_access_history;
