-- name: CreateKnownDevice :exec
INSERT INTO authn_known_devices (id, public_id, realm_id, user_id, lookup, data, created_at, last_seen_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListKnownDevicesByUser :many
SELECT * FROM authn_known_devices WHERE realm_id = ? AND user_id = ? ORDER BY created_at, id;

-- name: SeeKnownDevice :execrows
UPDATE authn_known_devices SET data = ?, last_seen_at = ? WHERE realm_id = ? AND id = ?;

-- name: DeleteKnownDevice :execrows
DELETE FROM authn_known_devices WHERE realm_id = ? AND id = ?;

-- name: DeleteKnownDevicesByUser :execrows
DELETE FROM authn_known_devices WHERE realm_id = ? AND user_id = ?;

-- name: CountKnownDevices :one
SELECT count(*) FROM authn_known_devices;

-- name: PurgeKnownDevices :execrows
DELETE FROM authn_known_devices WHERE id IN (SELECT d.id FROM authn_known_devices d ORDER BY d.id LIMIT sqlc.arg(lim));

-- name: GetNetworkProfile :one
SELECT * FROM authn_network_profiles WHERE realm_id = ? AND user_id = ?;

-- name: PutNetworkProfile :exec
INSERT INTO authn_network_profiles (realm_id, user_id, data, updated_at) VALUES (?, ?, ?, ?)
ON CONFLICT (realm_id, user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at;

-- name: DeleteNetworkProfile :exec
DELETE FROM authn_network_profiles WHERE realm_id = ? AND user_id = ?;

-- name: CountNetworkProfiles :one
SELECT count(*) FROM authn_network_profiles;

-- name: PurgeNetworkProfiles :execrows
DELETE FROM authn_network_profiles WHERE (realm_id, user_id) IN (SELECT p.realm_id, p.user_id FROM authn_network_profiles p ORDER BY p.realm_id, p.user_id LIMIT sqlc.arg(lim));

-- name: CreateDeviceBlock :exec
INSERT INTO authn_device_blocks (id, public_id, realm_id, user_id, lookup, device_id, reported_sid, target_started_at, created_at, expires_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: ListDeviceBlocksByUser :many
SELECT * FROM authn_device_blocks WHERE realm_id = ? AND user_id = ? ORDER BY created_at, id;

-- name: FindDeviceBlock :one
SELECT * FROM authn_device_blocks WHERE realm_id = ? AND user_id = ? AND lookup = ?;

-- name: GetDeviceBlockByPublicID :one
SELECT * FROM authn_device_blocks WHERE realm_id = ? AND public_id = ?;

-- name: DeleteDeviceBlock :execrows
DELETE FROM authn_device_blocks WHERE realm_id = ? AND id = ?;

-- name: DeleteDeviceBlocksByUser :execrows
DELETE FROM authn_device_blocks WHERE realm_id = ? AND user_id = ?;

-- name: CountDeviceBlocks :one
SELECT count(*) FROM authn_device_blocks;

-- name: PurgeDeviceBlocks :execrows
DELETE FROM authn_device_blocks WHERE id IN (SELECT b.id FROM authn_device_blocks b ORDER BY b.id LIMIT sqlc.arg(lim));
