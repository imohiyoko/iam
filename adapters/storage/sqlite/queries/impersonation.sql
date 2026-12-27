-- name: CreateImpersonationRequest :exec
INSERT INTO authn_impersonation_requests (id, public_id, realm_id, requester_id, user_id, client_id, reason, reference, approval,
    window_seconds, approvals, created_at, pending_until, approved_at, ends_at, consented_at, denied_at, revoked_at, revoked_by,
    notify_hold_until)
VALUES (sqlc.arg(id), sqlc.arg(public_id), sqlc.arg(realm_id), sqlc.arg(requester_id), sqlc.arg(user_id), sqlc.arg(client_id),
    sqlc.arg(reason), sqlc.arg(reference), sqlc.arg(approval), sqlc.arg(window_seconds), sqlc.arg(approvals), sqlc.arg(created_at),
    sqlc.arg(pending_until), sqlc.arg(approved_at), sqlc.arg(ends_at), sqlc.arg(consented_at), sqlc.arg(denied_at), sqlc.arg(revoked_at),
    sqlc.arg(revoked_by), sqlc.arg(notify_hold_until));

-- name: GetImpersonationRequest :one
SELECT * FROM authn_impersonation_requests WHERE realm_id = ? AND id = ?;

-- name: GetImpersonationRequestByPublicID :one
SELECT * FROM authn_impersonation_requests WHERE realm_id = ? AND public_id = ?;

-- name: UpdateImpersonationRequest :execrows
UPDATE authn_impersonation_requests SET
    approvals = sqlc.arg(approvals), approved_at = sqlc.arg(approved_at), ends_at = sqlc.arg(ends_at),
    consented_at = sqlc.arg(consented_at), denied_at = sqlc.arg(denied_at), revoked_at = sqlc.arg(revoked_at),
    revoked_by = sqlc.arg(revoked_by)
WHERE realm_id = sqlc.arg(realm_id) AND id = sqlc.arg(id);

-- name: LatestImpersonationRequest :one
SELECT * FROM authn_impersonation_requests WHERE realm_id = sqlc.arg(realm_id) AND requester_id = sqlc.arg(requester_id)
    AND user_id = sqlc.arg(user_id) AND client_id = sqlc.arg(client_id)
ORDER BY created_at DESC, id DESC LIMIT 1;

-- name: ListImpersonationRequestsByUser :many
SELECT * FROM authn_impersonation_requests WHERE realm_id = sqlc.arg(realm_id) AND user_id = sqlc.arg(user_id)
ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(lim);

-- name: ListImpersonationRequestsByRequester :many
SELECT * FROM authn_impersonation_requests WHERE realm_id = sqlc.arg(realm_id) AND requester_id = sqlc.arg(requester_id)
ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(lim);

-- name: DeleteImpersonationRequestsByUser :execrows
DELETE FROM authn_impersonation_requests WHERE realm_id = sqlc.arg(realm_id) AND (user_id = sqlc.arg(user_id) OR requester_id = sqlc.arg(user_id));

-- name: DeleteClientImpersonationRequests :exec
DELETE FROM authn_impersonation_requests WHERE realm_id = sqlc.arg(realm_id) AND client_id = sqlc.arg(client_id);

-- name: CountImpersonationRequests :one
SELECT count(*) FROM authn_impersonation_requests;

-- name: PurgeImpersonationRequests :execrows
DELETE FROM authn_impersonation_requests WHERE id IN (
    SELECT r.id FROM authn_impersonation_requests r ORDER BY r.id LIMIT sqlc.arg(lim));
