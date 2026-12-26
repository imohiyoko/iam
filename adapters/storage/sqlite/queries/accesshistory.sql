-- name: AddAccessHistory :exec
INSERT INTO authn_access_history (id, realm_id, user_id, seq, kind, sid, client_id, proxy, unusual, data, occurred_at)
VALUES (sqlc.arg(id), sqlc.arg(realm_id), sqlc.arg(user_id), sqlc.arg(seq), sqlc.arg(kind), sqlc.arg(sid), sqlc.arg(client_id),
    sqlc.arg(proxy), sqlc.arg(unusual), sqlc.arg(data), sqlc.arg(occurred_at))
ON CONFLICT (seq) DO NOTHING;

-- name: ListAccessHistory :many
SELECT * FROM authn_access_history h
WHERE h.realm_id = sqlc.arg(realm_id) AND h.user_id = sqlc.arg(user_id) AND h.seq < sqlc.arg(before_seq)
    AND h.occurred_at >= sqlc.arg(since) AND h.occurred_at <= sqlc.arg(until)
    AND (CAST(sqlc.arg(kind) AS TEXT) = '' OR h.kind = sqlc.arg(kind))
    AND (CAST(sqlc.arg(client_id) AS TEXT) = '' OR h.client_id = sqlc.arg(client_id))
    AND h.proxy >= sqlc.arg(min_proxy) AND h.unusual >= sqlc.arg(min_unusual)
ORDER BY h.seq DESC LIMIT sqlc.arg(lim);

-- name: LastAccessHistoryBySID :one
SELECT * FROM authn_access_history h
WHERE h.realm_id = sqlc.arg(realm_id) AND h.user_id = sqlc.arg(user_id) AND h.sid = sqlc.arg(sid) AND h.kind = sqlc.arg(kind)
    AND h.seq < sqlc.arg(before_seq)
ORDER BY h.seq DESC LIMIT 1;

-- name: MaxAccessHistorySeq :one
SELECT CAST(COALESCE(MAX(seq), 0) AS BIGINT) FROM authn_access_history;

-- name: PurgeAccessHistoryBefore :execrows
DELETE FROM authn_access_history WHERE id IN (
    SELECT h.id FROM authn_access_history h WHERE h.occurred_at < sqlc.arg(before) ORDER BY h.occurred_at LIMIT sqlc.arg(lim));

-- name: DeleteAccessHistoryByUser :execrows
DELETE FROM authn_access_history WHERE realm_id = sqlc.arg(realm_id) AND user_id = sqlc.arg(user_id);

-- name: CountAccessHistory :one
SELECT count(*) FROM authn_access_history;

-- name: PurgeAccessHistory :execrows
DELETE FROM authn_access_history WHERE id IN (SELECT h.id FROM authn_access_history h ORDER BY h.id LIMIT sqlc.arg(lim));

-- name: GetAccessHistoryPosition :one
SELECT next, fail_seq, failures FROM authn_access_history_position WHERE id = 1;

-- name: SaveAccessHistoryPosition :exec
INSERT INTO authn_access_history_position (id, next, fail_seq, failures) VALUES (1, sqlc.arg(next), sqlc.arg(fail_seq), sqlc.arg(failures))
ON CONFLICT (id) DO UPDATE SET next = excluded.next, fail_seq = excluded.fail_seq, failures = excluded.failures
WHERE excluded.next > authn_access_history_position.next
    OR (excluded.next = authn_access_history_position.next AND excluded.failures > authn_access_history_position.failures);

-- name: DeleteAccessHistoryPosition :exec
DELETE FROM authn_access_history_position;
