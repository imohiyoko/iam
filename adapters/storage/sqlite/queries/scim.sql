-- name: CreateSCIMResource :exec
INSERT INTO authn_scim_resources (realm_id, org_id, kind, resource_id, external_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: GetSCIMResource :one
SELECT * FROM authn_scim_resources WHERE realm_id = ? AND org_id = ? AND kind = ? AND resource_id = ?;

-- name: GetSCIMResourceByExternalID :one
SELECT * FROM authn_scim_resources WHERE realm_id = ? AND org_id = ? AND kind = ? AND external_id = ?;

-- name: SetSCIMExternalID :execrows
UPDATE authn_scim_resources SET external_id = ?, updated_at = ? WHERE realm_id = ? AND org_id = ? AND kind = ? AND resource_id = ?;

-- name: ListSCIMResources :many
SELECT * FROM authn_scim_resources WHERE realm_id = sqlc.arg(realm_id) AND org_id = sqlc.arg(org_id) AND kind = sqlc.arg(kind)
ORDER BY created_at, resource_id LIMIT sqlc.arg(lim) OFFSET sqlc.arg(off);

-- name: CountSCIMResources :one
SELECT count(*) FROM authn_scim_resources WHERE realm_id = ? AND org_id = ? AND kind = ?;

-- name: DeleteSCIMResource :execrows
DELETE FROM authn_scim_resources WHERE realm_id = ? AND org_id = ? AND kind = ? AND resource_id = ?;

-- name: CountAllSCIMResources :one
SELECT count(*) FROM authn_scim_resources;

-- name: PurgeSCIMResources :execrows
DELETE FROM authn_scim_resources WHERE resource_id IN (SELECT r.resource_id FROM authn_scim_resources r ORDER BY r.resource_id LIMIT sqlc.arg(lim));
