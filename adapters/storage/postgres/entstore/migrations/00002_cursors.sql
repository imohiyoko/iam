-- IAM の出来事（監査ログ）を読み進めた位置（ADR 0131 の実装 4。SQLite の entstore 00002）。名前ごとに 1 行。

-- +goose Up
CREATE TABLE entitlements_cursors (
    name TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    seq  BIGINT NOT NULL
);

-- +goose Down
DROP TABLE entitlements_cursors;
