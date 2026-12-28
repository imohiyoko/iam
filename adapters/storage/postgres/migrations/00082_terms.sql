-- 規約・プライバシーポリシーなどの版と、本人の同意の記録（フィーチャー terms。ADR 0158。SQLite の 00099）。文面は持たない。
-- sha256 は文面の SHA-256（16 進）で、空文字は登録なし。

-- +goose Up
CREATE TABLE terms_versions (
    id           TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    public_id    TEXT COLLATE "C" NOT NULL,
    realm_id     TEXT COLLATE "C" NOT NULL,
    document     TEXT COLLATE "C" NOT NULL,
    version      TEXT COLLATE "C" NOT NULL,
    title        TEXT COLLATE "C" NOT NULL,
    url          TEXT COLLATE "C" NOT NULL,
    sha256       TEXT COLLATE "C" NOT NULL,
    effective_at TEXT COLLATE "C" NOT NULL,
    created_by   TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    retired_at   TEXT COLLATE "C",
    UNIQUE (realm_id, public_id),
    UNIQUE (realm_id, document, version)
);

CREATE TABLE terms_acceptances (
    realm_id    TEXT COLLATE "C" NOT NULL,
    user_id     TEXT COLLATE "C" NOT NULL,
    version_id  TEXT COLLATE "C" NOT NULL REFERENCES terms_versions (id),
    accepted_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, user_id, version_id)
);

CREATE INDEX terms_acceptances_version ON terms_acceptances (version_id);

-- +goose Down
DROP TABLE terms_acceptances;
DROP TABLE terms_versions;
