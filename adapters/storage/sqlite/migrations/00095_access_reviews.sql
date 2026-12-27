-- M12：アクセスの棚卸し（ADR 0139）。項目は、始めたときの付与と Group の所属の写し。ID は公開 ID で持つ。

-- +goose Up
CREATE TABLE authz_access_reviews (
    id              TEXT PRIMARY KEY,
    public_id       TEXT NOT NULL,
    realm_id        TEXT NOT NULL,
    org_id          TEXT NOT NULL,
    name            TEXT NOT NULL,
    unreviewed      TEXT NOT NULL CHECK (unreviewed IN ('keep', 'remove')),
    status          TEXT NOT NULL CHECK (status IN ('open', 'completed', 'expired', 'cancelled')),
    created_by_type TEXT NOT NULL,
    created_by      TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    due_at          TEXT NOT NULL,
    closed_at       TEXT,
    UNIQUE (realm_id, public_id)
) STRICT;

CREATE INDEX authz_access_reviews_org ON authz_access_reviews (realm_id, org_id, created_at, id);
-- 開いている棚卸しは Org に1つ。
CREATE UNIQUE INDEX authz_access_reviews_open ON authz_access_reviews (realm_id, org_id) WHERE status = 'open';

CREATE TABLE authz_access_review_items (
    realm_id        TEXT NOT NULL,
    review_id       TEXT NOT NULL REFERENCES authz_access_reviews (id),
    seq             INTEGER NOT NULL,
    kind            TEXT NOT NULL CHECK (kind IN ('role_binding', 'group_member')),
    binding_id      TEXT NOT NULL,
    role            TEXT NOT NULL,
    role_name       TEXT NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     TEXT NOT NULL,
    group_id        TEXT NOT NULL,
    group_name      TEXT NOT NULL,
    principal_type  TEXT NOT NULL,
    principal_id    TEXT NOT NULL,
    valid_from      TEXT,
    valid_until     TEXT,
    granted_at      TEXT NOT NULL,
    state           TEXT NOT NULL,
    decided_by_type TEXT NOT NULL,
    decided_by      TEXT NOT NULL,
    decided_at      TEXT,
    comment         TEXT NOT NULL,
    PRIMARY KEY (review_id, seq)
) STRICT;

-- +goose Down
DROP TABLE authz_access_review_items;
DROP TABLE authz_access_reviews;
