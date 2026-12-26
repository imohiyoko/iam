-- 福利厚生の規則と、規則から作った利用権を引く索引（ADR 0131 の実装 4b）。

-- +goose Up
CREATE TABLE entitlements_benefit_rules (
    realm_id      TEXT NOT NULL,
    id            TEXT NOT NULL,
    org_id        TEXT NOT NULL,
    plan_id       TEXT NOT NULL,
    grace_seconds INTEGER NOT NULL,
    created_at    TEXT NOT NULL,
    ended_at      TEXT,
    PRIMARY KEY (realm_id, id)
) STRICT;

CREATE INDEX entitlements_benefit_rules_org ON entitlements_benefit_rules (realm_id, org_id, created_at);

CREATE INDEX entitlements_entitlements_source ON entitlements_entitlements (realm_id, source, source_ref, created_at);

-- +goose Down
DROP INDEX entitlements_entitlements_source;
DROP TABLE entitlements_benefit_rules;
