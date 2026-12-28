-- 規約・プライバシーポリシーなどの版と、本人の同意の記録（フィーチャー terms。ADR 0154）。文面は持たない。
-- sha256 は文面の SHA-256（16 進）で、空文字は登録なし。

-- +goose Up
CREATE TABLE terms_versions (
    id           TEXT NOT NULL PRIMARY KEY,
    public_id    TEXT NOT NULL,
    realm_id     TEXT NOT NULL,
    document     TEXT NOT NULL,
    version      TEXT NOT NULL,
    title        TEXT NOT NULL,
    url          TEXT NOT NULL,
    sha256       TEXT NOT NULL,
    effective_at TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    retired_at   TEXT,
    UNIQUE (realm_id, public_id),
    UNIQUE (realm_id, document, version)
) STRICT;

CREATE TABLE terms_acceptances (
    realm_id    TEXT NOT NULL,
    user_id     TEXT NOT NULL,
    version_id  TEXT NOT NULL REFERENCES terms_versions (id),
    accepted_at TEXT NOT NULL,
    PRIMARY KEY (realm_id, user_id, version_id)
) STRICT;

CREATE INDEX terms_acceptances_version ON terms_acceptances (version_id);

-- +goose Down
DROP TABLE terms_acceptances;
DROP TABLE terms_versions;
