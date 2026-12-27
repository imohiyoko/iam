-- name: GetPlan :one
SELECT * FROM entitlements_plans WHERE realm_id = ? AND id = ?;

-- name: PutPlan :exec
INSERT INTO entitlements_plans (realm_id, id, service, name, features, limits, org_kinds, seat_mode, machine_access, machine_features,
    machine_included)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (realm_id, id) DO UPDATE SET service = excluded.service, name = excluded.name, features = excluded.features,
    limits = excluded.limits, org_kinds = excluded.org_kinds, seat_mode = excluded.seat_mode, machine_access = excluded.machine_access,
    machine_features = excluded.machine_features, machine_included = excluded.machine_included;

-- name: GetOrg :one
SELECT * FROM entitlements_orgs WHERE realm_id = ? AND id = ?;

-- name: PutOrg :exec
INSERT INTO entitlements_orgs (realm_id, id, kind) VALUES (?, ?, ?)
ON CONFLICT (realm_id, id) DO UPDATE SET kind = excluded.kind;

-- name: GetEntitlement :one
SELECT * FROM entitlements_entitlements WHERE realm_id = ? AND id = ?;

-- name: CreateEntitlement :exec
INSERT INTO entitlements_entitlements (realm_id, id, org_id, plan_id, seats, machine_seats, source, source_ref, payer_org_id, starts_at,
    ends_at, status, suspend_reason, suspended_at, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateEntitlement :execrows
UPDATE entitlements_entitlements SET org_id = ?, plan_id = ?, seats = ?, machine_seats = ?, source = ?, source_ref = ?, payer_org_id = ?,
    starts_at = ?, ends_at = ?, status = ?, suspend_reason = ?, suspended_at = ?, created_at = ?
WHERE realm_id = ? AND id = ?;

-- name: ListEntitlementsByOrg :many
SELECT * FROM entitlements_entitlements WHERE realm_id = ? AND org_id = ? ORDER BY created_at, id;

-- name: GetSeat :one
SELECT * FROM entitlements_seats WHERE realm_id = ? AND id = ?;

-- name: CreateSeat :exec
INSERT INTO entitlements_seats (realm_id, id, entitlement_id, holder_type, user_id, starts_at, ends_at, end_reason)
VALUES (?, ?, ?, ?, ?, ?, ?, ?);

-- name: UpdateSeat :execrows
UPDATE entitlements_seats SET entitlement_id = ?, holder_type = ?, user_id = ?, starts_at = ?, ends_at = ?, end_reason = ?
WHERE realm_id = ? AND id = ?;

-- name: ListSeatsByEntitlement :many
SELECT * FROM entitlements_seats WHERE realm_id = ? AND entitlement_id = ? ORDER BY starts_at, id;

-- name: ListOpenSeats :many
SELECT * FROM entitlements_seats
WHERE ends_at IS NULL
    AND (realm_id > sqlc.arg(after_realm) OR (realm_id = sqlc.arg(after_realm) AND id > sqlc.arg(after_id)))
ORDER BY realm_id, id LIMIT sqlc.arg(lim);

-- name: CreateNotice :exec
INSERT INTO entitlements_notices (realm_id, id, kind, ref_id, reason, created_at) VALUES (?, ?, ?, ?, ?, ?);

-- name: ListNotices :many
SELECT * FROM entitlements_notices ORDER BY created_at, realm_id, id LIMIT sqlc.arg(lim);

-- name: DeleteNotice :exec
DELETE FROM entitlements_notices WHERE realm_id = ? AND id = ?;

-- name: GetCursor :one
SELECT seq FROM entitlements_cursors WHERE name = ?;

-- name: PutCursor :exec
INSERT INTO entitlements_cursors (name, seq) VALUES (?, ?)
ON CONFLICT (name) DO UPDATE SET seq = excluded.seq;

-- name: ListEntitlementsBySource :many
SELECT * FROM entitlements_entitlements WHERE realm_id = ? AND source = ? AND source_ref = ? ORDER BY created_at, id;

-- name: GetBenefitRule :one
SELECT * FROM entitlements_benefit_rules WHERE realm_id = ? AND id = ?;

-- name: CreateBenefitRule :exec
INSERT INTO entitlements_benefit_rules (realm_id, id, org_id, plan_id, grace_seconds, created_at, ended_at)
VALUES (?, ?, ?, ?, ?, ?, ?);

-- name: UpdateBenefitRule :execrows
UPDATE entitlements_benefit_rules SET grace_seconds = ?, ended_at = ? WHERE realm_id = ? AND id = ?;

-- name: ListBenefitRulesByOrg :many
SELECT * FROM entitlements_benefit_rules WHERE realm_id = ? AND org_id = ? ORDER BY created_at, id;

-- name: ListActiveBenefitRules :many
SELECT * FROM entitlements_benefit_rules
WHERE ended_at IS NULL AND (realm_id > sqlc.arg(after_realm) OR (realm_id = sqlc.arg(after_realm) AND id > sqlc.arg(after_id)))
ORDER BY realm_id, id LIMIT sqlc.arg(lim);

-- name: ListDueEntitlements :many
SELECT * FROM entitlements_entitlements
WHERE status <> 'ended' AND (status = 'suspended' OR (ends_at IS NOT NULL AND ends_at <= sqlc.arg(now)))
    AND (realm_id > sqlc.arg(after_realm) OR (realm_id = sqlc.arg(after_realm) AND id > sqlc.arg(after_id)))
ORDER BY realm_id, id LIMIT sqlc.arg(lim);
