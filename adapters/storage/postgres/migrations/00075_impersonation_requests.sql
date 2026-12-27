-- なりすまし（代理ログイン）の依頼（フィーチャー impersonation。ADR 0135。SQLite の 00092）。

-- +goose Up
CREATE TABLE authn_impersonation_requests (
    id                TEXT COLLATE "C" NOT NULL PRIMARY KEY,
    public_id         TEXT COLLATE "C" NOT NULL,
    realm_id          TEXT COLLATE "C" NOT NULL,
    requester_id      TEXT COLLATE "C" NOT NULL,
    user_id           TEXT COLLATE "C" NOT NULL,
    client_id         TEXT COLLATE "C" NOT NULL,
    reason            TEXT COLLATE "C" NOT NULL,
    reference         TEXT COLLATE "C" NOT NULL,
    approval          TEXT COLLATE "C" NOT NULL,
    window_seconds    BIGINT NOT NULL,
    approvals         TEXT COLLATE "C" NOT NULL,
    created_at        TEXT COLLATE "C" NOT NULL,
    pending_until     TEXT COLLATE "C" NOT NULL,
    approved_at       TEXT COLLATE "C",
    ends_at           TEXT COLLATE "C",
    consented_at      TEXT COLLATE "C",
    denied_at         TEXT COLLATE "C",
    revoked_at        TEXT COLLATE "C",
    revoked_by        TEXT COLLATE "C" NOT NULL,
    notify_hold_until TEXT COLLATE "C"
);

CREATE UNIQUE INDEX authn_impersonation_requests_public ON authn_impersonation_requests (realm_id, public_id);
CREATE INDEX authn_impersonation_requests_user ON authn_impersonation_requests (realm_id, user_id, created_at);
CREATE INDEX authn_impersonation_requests_requester ON authn_impersonation_requests (realm_id, requester_id, created_at);
CREATE INDEX authn_impersonation_requests_client ON authn_impersonation_requests (realm_id, client_id);

ALTER TABLE authn_oidc_grants ADD COLUMN impersonation_request_id TEXT COLLATE "C" NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE authn_oidc_grants DROP COLUMN impersonation_request_id;
DROP TABLE authn_impersonation_requests;
