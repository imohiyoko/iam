-- name: CreateAccessReview :exec
INSERT INTO authz_access_reviews (id, public_id, realm_id, org_id, name, unreviewed, status, created_by_type, created_by, created_at, due_at, closed_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: CreateAccessReviewItem :exec
INSERT INTO authz_access_review_items (realm_id, review_id, seq, kind, binding_id, role, role_name, resource_type, resource_id, group_id, group_name,
    principal_type, principal_id, valid_from, valid_until, granted_at, state, decided_by_type, decided_by, decided_at, comment)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);

-- name: GetAccessReview :one
SELECT * FROM authz_access_reviews WHERE realm_id = ? AND org_id = ? AND public_id = ?;

-- name: GetAccessReviewByPublicID :one
SELECT * FROM authz_access_reviews WHERE realm_id = ? AND public_id = ?;

-- name: ListAccessReviews :many
SELECT * FROM authz_access_reviews WHERE realm_id = sqlc.arg(realm_id) AND org_id = sqlc.arg(org_id)
ORDER BY created_at DESC, id DESC LIMIT sqlc.arg(lim);

-- name: CloseAccessReview :execrows
UPDATE authz_access_reviews SET status = ?, closed_at = ? WHERE realm_id = ? AND id = ? AND status = 'open';

-- name: ListAccessReviewItems :many
SELECT * FROM authz_access_review_items WHERE realm_id = sqlc.arg(realm_id) AND review_id = sqlc.arg(review_id) AND seq > sqlc.arg(after)
ORDER BY seq LIMIT sqlc.arg(lim);

-- name: ListAccessReviewItemsByState :many
SELECT * FROM authz_access_review_items WHERE realm_id = sqlc.arg(realm_id) AND review_id = sqlc.arg(review_id) AND state = sqlc.arg(state)
    AND seq > sqlc.arg(after)
ORDER BY seq LIMIT sqlc.arg(lim);

-- name: GetAccessReviewItem :one
SELECT * FROM authz_access_review_items WHERE realm_id = ? AND review_id = ? AND seq = ?;

-- name: SetAccessReviewDecision :execrows
UPDATE authz_access_review_items SET state = ?, decided_by_type = ?, decided_by = ?, decided_at = ?, comment = ?
WHERE realm_id = ? AND review_id = ? AND seq = ?;

-- name: CountAccessReviewItemsByState :many
SELECT state, count(*) AS n FROM authz_access_review_items WHERE realm_id = ? AND review_id = ? GROUP BY state;

-- name: DeleteOrgAccessReviewItems :exec
DELETE FROM authz_access_review_items WHERE review_id IN (SELECT r.id FROM authz_access_reviews r WHERE r.realm_id = ? AND r.org_id = ?);

-- name: DeleteOrgAccessReviews :exec
DELETE FROM authz_access_reviews WHERE realm_id = ? AND org_id = ?;

-- name: CountAccessReviews :one
SELECT count(*) FROM authz_access_reviews;

-- name: CountAccessReviewItems :one
SELECT count(*) FROM authz_access_review_items;

-- name: PurgeAccessReviewItems :execrows
DELETE FROM authz_access_review_items WHERE (review_id, seq) IN (
    SELECT i.review_id, i.seq FROM authz_access_review_items i ORDER BY i.review_id, i.seq LIMIT sqlc.arg(lim));

-- name: PurgeAccessReviews :execrows
DELETE FROM authz_access_reviews WHERE id IN (SELECT r.id FROM authz_access_reviews r ORDER BY r.id LIMIT sqlc.arg(lim));
