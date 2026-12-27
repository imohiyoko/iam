-- なりすまし（代理ログイン）の依頼（フィーチャー impersonation。ADR 0135）。承認済みで期限内の依頼があるときだけなりすましを許す。
-- 状態（承認待ち・承認済み・拒否・取り消し・期限切れ）は時刻の列から決める。

-- +goose Up
CREATE TABLE authn_impersonation_requests (
    id                TEXT NOT NULL PRIMARY KEY,
    public_id         TEXT NOT NULL,
    realm_id          TEXT NOT NULL,
    requester_id      TEXT NOT NULL, -- 依頼した運営者（内部 ID）
    user_id           TEXT NOT NULL, -- なりすます本人（内部 ID）
    client_id         TEXT NOT NULL, -- 使う連携先（内部 ID）
    reason            TEXT NOT NULL,
    reference         TEXT NOT NULL,
    approval          TEXT NOT NULL, -- user / operators
    window_seconds    INTEGER NOT NULL,
    approvals         TEXT NOT NULL, -- JSON の配列（運営者の承認）
    created_at        TEXT NOT NULL,
    pending_until     TEXT NOT NULL,
    approved_at       TEXT,
    ends_at           TEXT,
    consented_at      TEXT,
    denied_at         TEXT,
    revoked_at        TEXT,
    revoked_by        TEXT NOT NULL,
    notify_hold_until TEXT
) STRICT;

CREATE UNIQUE INDEX authn_impersonation_requests_public ON authn_impersonation_requests (realm_id, public_id);
CREATE INDEX authn_impersonation_requests_user ON authn_impersonation_requests (realm_id, user_id, created_at);
CREATE INDEX authn_impersonation_requests_requester ON authn_impersonation_requests (realm_id, requester_id, created_at);
CREATE INDEX authn_impersonation_requests_client ON authn_impersonation_requests (realm_id, client_id);

ALTER TABLE authn_oidc_grants ADD COLUMN impersonation_request_id TEXT NOT NULL DEFAULT ''; -- なりすましを許した依頼（内部 ID）

-- +goose Down
ALTER TABLE authn_oidc_grants DROP COLUMN impersonation_request_id;
DROP TABLE authn_impersonation_requests;
