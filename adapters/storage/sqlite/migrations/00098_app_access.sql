-- M12：連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）。authn_app_access に行がある連携先は、subjects の相手だけが使える
-- （1 つも無ければだれも使えない）。行が無ければ絞らない。app_id は clients の内部 ID か、SAML の SP・WS-Federation の RP の ID。

-- +goose Up
CREATE TABLE authn_app_access (
    realm_id   TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('client', 'saml_sp', 'wsfed_rp')),
    app_id     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (realm_id, kind, app_id)
) STRICT;

CREATE TABLE authn_app_access_subjects (
    realm_id     TEXT NOT NULL,
    kind         TEXT NOT NULL,
    app_id       TEXT NOT NULL,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('org', 'group', 'user')),
    subject_id   TEXT NOT NULL,
    PRIMARY KEY (realm_id, kind, app_id, subject_type, subject_id),
    FOREIGN KEY (realm_id, kind, app_id) REFERENCES authn_app_access (realm_id, kind, app_id)
) STRICT;

CREATE INDEX authn_app_access_subjects_subject ON authn_app_access_subjects (realm_id, subject_type, subject_id);

-- +goose Down
DROP INDEX authn_app_access_subjects_subject;
DROP TABLE authn_app_access_subjects;
DROP TABLE authn_app_access;
