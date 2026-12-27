-- name: GetAppAccess :one
SELECT * FROM authn_app_access WHERE realm_id = ? AND kind = ? AND app_id = ?;

-- name: ListAppAccessSubjects :many
SELECT * FROM authn_app_access_subjects WHERE realm_id = ? AND kind = ? AND app_id = ? ORDER BY subject_type, subject_id;

-- name: PutAppAccess :exec
INSERT INTO authn_app_access (realm_id, kind, app_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (realm_id, kind, app_id) DO UPDATE SET updated_at = excluded.updated_at;

-- name: AddAppAccessSubject :exec
INSERT INTO authn_app_access_subjects (realm_id, kind, app_id, subject_type, subject_id) VALUES (?, ?, ?, ?, ?)
ON CONFLICT DO NOTHING;

-- name: DeleteAppAccess :execrows
DELETE FROM authn_app_access WHERE realm_id = ? AND kind = ? AND app_id = ?;

-- name: DeleteAppAccessSubjects :exec
DELETE FROM authn_app_access_subjects WHERE realm_id = ? AND kind = ? AND app_id = ?;

-- name: ListAppAccessBySubject :many
SELECT * FROM authn_app_access_subjects WHERE realm_id = ? AND subject_type = ? AND subject_id = ? ORDER BY kind, app_id;

-- name: DeleteAppAccessBySubject :execrows
DELETE FROM authn_app_access_subjects WHERE realm_id = ? AND subject_type = ? AND subject_id = ?;

-- name: CountAppAccess :one
SELECT count(*) FROM authn_app_access WHERE kind = ?;

-- name: ListAppAccessByKind :many
SELECT * FROM authn_app_access WHERE kind = ? ORDER BY realm_id, app_id LIMIT sqlc.arg(lim);
