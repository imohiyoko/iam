-- M11：SCIM が扱うユーザーと Group（ADR 0137。SQLite の 00093）。

-- +goose Up
CREATE TABLE authn_scim_resources (
    realm_id    TEXT COLLATE "C" NOT NULL,
    org_id      TEXT COLLATE "C" NOT NULL,
    kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('user', 'group')),
    resource_id TEXT COLLATE "C" NOT NULL,
    external_id TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (realm_id, org_id, kind, resource_id),
    UNIQUE (realm_id, org_id, kind, external_id)
);

CREATE INDEX authn_scim_resources_created_at ON authn_scim_resources (realm_id, org_id, kind, created_at, resource_id);

-- +goose Down
DROP TABLE authn_scim_resources;
