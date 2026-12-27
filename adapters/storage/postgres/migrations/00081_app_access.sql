-- M12：連携先ごとに使える会社・Group・人の絞り込み（ADR 0149。SQLite の 00098）。

-- +goose Up
CREATE TABLE authn_app_access (
    realm_id   TEXT COLLATE "C" NOT NULL,
    kind       TEXT COLLATE "C" NOT NULL CHECK (kind IN ('client', 'saml_sp', 'wsfed_rp')),
    app_id     TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, kind, app_id)
);

CREATE TABLE authn_app_access_subjects (
    realm_id     TEXT COLLATE "C" NOT NULL,
    kind         TEXT COLLATE "C" NOT NULL,
    app_id       TEXT COLLATE "C" NOT NULL,
    subject_type TEXT COLLATE "C" NOT NULL CHECK (subject_type IN ('org', 'group', 'user')),
    subject_id   TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, kind, app_id, subject_type, subject_id),
    FOREIGN KEY (realm_id, kind, app_id) REFERENCES authn_app_access (realm_id, kind, app_id)
);

CREATE INDEX authn_app_access_subjects_subject ON authn_app_access_subjects (realm_id, subject_type, subject_id);

-- +goose Down
DROP INDEX authn_app_access_subjects_subject;
DROP TABLE authn_app_access_subjects;
DROP TABLE authn_app_access;
