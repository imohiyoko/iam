-- 本人に見せるアクセス履歴（フィーチャー access_history。ADR 0132）。監査ログのイベント（seq）から作る。
-- data は接続元の詳細で、ユーザーのデータ鍵で暗号化して置く（9.5）。絞り込みに使う列だけを平文で持つ。

-- +goose Up
CREATE TABLE authn_access_history (
    id          TEXT NOT NULL PRIMARY KEY,
    realm_id    TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    seq         INTEGER NOT NULL UNIQUE,
    kind        TEXT NOT NULL,
    sid         TEXT NOT NULL,
    client_id   TEXT NOT NULL,
    proxy       INTEGER NOT NULL,
    unusual     INTEGER NOT NULL,
    data        BLOB NOT NULL,
    occurred_at TEXT NOT NULL
) STRICT;

CREATE INDEX authn_access_history_user ON authn_access_history (realm_id, user_id, seq);
CREATE INDEX authn_access_history_session ON authn_access_history (realm_id, user_id, sid, kind, seq);
CREATE INDEX authn_access_history_occurred ON authn_access_history (occurred_at);

-- +goose Down
DROP TABLE authn_access_history;
