-- M12：アクセスの棚卸し（ADR 0139。SQLite の 00095）。項目は、始めたときの付与と Group の所属の写し。ID は公開 ID で持つ。

-- +goose Up
CREATE TABLE authz_access_reviews (
    id              TEXT COLLATE "C" PRIMARY KEY,
    public_id       TEXT COLLATE "C" NOT NULL,
    realm_id        TEXT COLLATE "C" NOT NULL,
    org_id          TEXT COLLATE "C" NOT NULL,
    name            TEXT COLLATE "C" NOT NULL,
    unreviewed      TEXT COLLATE "C" NOT NULL CHECK (unreviewed IN ('keep', 'remove')),
    status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('open', 'completed', 'expired', 'cancelled')),
    created_by_type TEXT COLLATE "C" NOT NULL,
    created_by      TEXT COLLATE "C" NOT NULL,
    created_at      TEXT COLLATE "C" NOT NULL,
    due_at          TEXT COLLATE "C" NOT NULL,
    closed_at       TEXT COLLATE "C",
    UNIQUE (realm_id, public_id)
);

CREATE INDEX authz_access_reviews_org ON authz_access_reviews (realm_id, org_id, created_at, id);
-- 開いている棚卸しは Org に1つ。
CREATE UNIQUE INDEX authz_access_reviews_open ON authz_access_reviews (realm_id, org_id) WHERE status = 'open';

CREATE TABLE authz_access_review_items (
    realm_id        TEXT COLLATE "C" NOT NULL,
    review_id       TEXT COLLATE "C" NOT NULL REFERENCES authz_access_reviews (id),
    seq             BIGINT NOT NULL,
    kind            TEXT COLLATE "C" NOT NULL CHECK (kind IN ('role_binding', 'group_member')),
    binding_id      TEXT COLLATE "C" NOT NULL,
    role            TEXT COLLATE "C" NOT NULL,
    role_name       TEXT COLLATE "C" NOT NULL,
    resource_type   TEXT COLLATE "C" NOT NULL,
    resource_id     TEXT COLLATE "C" NOT NULL,
    group_id        TEXT COLLATE "C" NOT NULL,
    group_name      TEXT COLLATE "C" NOT NULL,
    principal_type  TEXT COLLATE "C" NOT NULL,
    principal_id    TEXT COLLATE "C" NOT NULL,
    valid_from      TEXT COLLATE "C",
    valid_until     TEXT COLLATE "C",
    granted_at      TEXT COLLATE "C" NOT NULL,
    state           TEXT COLLATE "C" NOT NULL,
    decided_by_type TEXT COLLATE "C" NOT NULL,
    decided_by      TEXT COLLATE "C" NOT NULL,
    decided_at      TEXT COLLATE "C",
    comment         TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (review_id, seq)
);

-- +goose Down
DROP TABLE authz_access_review_items;
DROP TABLE authz_access_reviews;
