-- IAM の出来事（監査ログ）を読み進めた位置（ADR 0131 の実装 4）。名前ごとに 1 行。

-- +goose Up
CREATE TABLE entitlements_cursors (
    name TEXT NOT NULL PRIMARY KEY,
    seq  INTEGER NOT NULL
) STRICT;

-- +goose Down
DROP TABLE entitlements_cursors;
