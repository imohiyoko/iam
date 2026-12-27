-- M11：SCIM（Org の人事システムからの反映。ADR 0137）が扱うユーザーと Group。
-- SCIM からは、ここに載っているものだけが見え、変えられる。external_id は人事システムの側の ID（無ければ NULL）。

-- +goose Up
CREATE TABLE authn_scim_resources (
    realm_id    TEXT NOT NULL,
    org_id      TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('user', 'group')),
    resource_id TEXT NOT NULL,
    external_id TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (realm_id, org_id, kind, resource_id),
    UNIQUE (realm_id, org_id, kind, external_id)
) STRICT;

CREATE INDEX authn_scim_resources_created_at ON authn_scim_resources (realm_id, org_id, kind, created_at, resource_id);

-- +goose Down
DROP TABLE authn_scim_resources;
