-- name: CreateTermsVersion :exec
INSERT INTO terms_versions (id, public_id, realm_id, document, version, title, url, sha256, effective_at, created_by, created_at, retired_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetTermsVersion :one
SELECT * FROM terms_versions WHERE realm_id = ? AND public_id = ?;

-- name: ListTermsVersions :many
SELECT * FROM terms_versions WHERE realm_id = ? ORDER BY document, effective_at DESC, created_at DESC, id DESC;

-- name: RetireTermsVersion :execrows
UPDATE terms_versions SET retired_at = COALESCE(retired_at, sqlc.arg(retired_at)) WHERE realm_id = sqlc.arg(realm_id) AND id = sqlc.arg(id);

-- name: AcceptTerms :execrows
INSERT INTO terms_acceptances (realm_id, user_id, version_id, accepted_at) VALUES (?, ?, ?, ?)
ON CONFLICT DO NOTHING;

-- name: MergeTermsAcceptance :exec
INSERT INTO terms_acceptances (realm_id, user_id, version_id, accepted_at) VALUES (?, ?, ?, ?)
ON CONFLICT (realm_id, user_id, version_id) DO UPDATE SET accepted_at = excluded.accepted_at
WHERE excluded.accepted_at < terms_acceptances.accepted_at;

-- name: ListTermsAcceptances :many
SELECT * FROM terms_acceptances WHERE realm_id = ? AND user_id = ? ORDER BY accepted_at, version_id;

-- name: DeleteTermsAcceptancesByUser :execrows
DELETE FROM terms_acceptances WHERE realm_id = ? AND user_id = ?;

-- name: CountTermsVersions :one
SELECT count(*) FROM terms_versions;

-- name: CountTermsAcceptances :one
SELECT count(*) FROM terms_acceptances;

-- name: ListTermsAcceptancesToPurge :many
SELECT * FROM terms_acceptances ORDER BY realm_id, user_id, version_id LIMIT sqlc.arg(lim);

-- name: DeleteTermsAcceptance :exec
DELETE FROM terms_acceptances WHERE realm_id = ? AND user_id = ? AND version_id = ?;

-- name: PurgeTermsVersions :execrows
DELETE FROM terms_versions WHERE id IN (SELECT v.id FROM terms_versions v ORDER BY v.id LIMIT sqlc.arg(lim));
