-- 本人に見せるアクセス履歴（フィーチャー access_history。ADR 0132。SQLite の 00089）。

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

-- +goose Down
DROP TABLE authn_access_history;
