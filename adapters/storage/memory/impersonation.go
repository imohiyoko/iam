package memory

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// impersonationRequests はなりすましの依頼（ADR 0135）。キーは内部 ID。
type impersonationRequests struct{ t *tx }

func cloneImpersonationRequest(r port.ImpersonationRequest) port.ImpersonationRequest {
	r.Approvals = slices.Clone(r.Approvals)
	r.ApprovedAt, r.EndsAt, r.ConsentedAt = cloneTimePtr(r.ApprovedAt), cloneTimePtr(r.EndsAt), cloneTimePtr(r.ConsentedAt)
	r.DeniedAt, r.RevokedAt, r.NotifyHoldUntil = cloneTimePtr(r.DeniedAt), cloneTimePtr(r.RevokedAt), cloneTimePtr(r.NotifyHoldUntil)
	return r
}

func (r impersonationRequests) Create(_ context.Context, x port.ImpersonationRequest) error {
	for _, y := range r.t.s.impersonationRequests {
		if y.ID == x.ID || (y.RealmID == x.RealmID && y.PublicID == x.PublicID) {
			return errs.New(errs.KindConflict, "impersonation request %s exists", x.PublicID)
		}
	}
	setKey(r.t, r.t.s.impersonationRequests, x.ID, cloneImpersonationRequest(x))
	return nil
}

func (r impersonationRequests) Get(_ context.Context, realmID, id string) (port.ImpersonationRequest, error) {
	x, err := get(r.t.s.impersonationRequests, realmID, id, func(x port.ImpersonationRequest) string { return x.RealmID }, "impersonation request")
	return cloneImpersonationRequest(x), err
}

func (r impersonationRequests) GetByPublicID(_ context.Context, realmID, publicID string) (port.ImpersonationRequest, error) {
	for _, x := range r.t.s.impersonationRequests {
		if x.RealmID == realmID && x.PublicID == publicID {
			return cloneImpersonationRequest(x), nil
		}
	}
	return port.ImpersonationRequest{}, errs.New(errs.KindNotFound, "impersonation request %s", publicID)
}

func (r impersonationRequests) Update(_ context.Context, x port.ImpersonationRequest) error {
	cur, err := get(r.t.s.impersonationRequests, x.RealmID, x.ID, func(x port.ImpersonationRequest) string { return x.RealmID }, "impersonation request")
	if err != nil {
		return err
	}
	cur.Approvals, cur.ApprovedAt, cur.EndsAt, cur.ConsentedAt = x.Approvals, x.ApprovedAt, x.EndsAt, x.ConsentedAt
	cur.DeniedAt, cur.RevokedAt, cur.RevokedBy = x.DeniedAt, x.RevokedAt, x.RevokedBy
	setKey(r.t, r.t.s.impersonationRequests, x.ID, cloneImpersonationRequest(cur))
	return nil
}

// newest は条件に合う依頼を作成時刻の降順（同時刻は ID の降順）に最大 limit 件返す。
func (r impersonationRequests) newest(limit int, match func(port.ImpersonationRequest) bool) []port.ImpersonationRequest {
	var out []port.ImpersonationRequest
	for _, x := range r.t.s.impersonationRequests {
		if match(x) {
			out = append(out, cloneImpersonationRequest(x))
		}
	}
	slices.SortFunc(out, func(a, b port.ImpersonationRequest) int {
		return cmp.Or(b.CreatedAt.Compare(a.CreatedAt), strings.Compare(b.ID, a.ID))
	})
	if len(out) > limit {
		out = out[:max(limit, 0)]
	}
	return out
}

func (r impersonationRequests) Latest(_ context.Context, realmID, requesterID, userID, clientID string) (port.ImpersonationRequest, error) {
	out := r.newest(1, func(x port.ImpersonationRequest) bool {
		return x.RealmID == realmID && x.RequesterID == requesterID && x.UserID == userID && x.ClientID == clientID
	})
	if len(out) == 0 {
		return port.ImpersonationRequest{}, errs.New(errs.KindNotFound, "impersonation request")
	}
	return out[0], nil
}

func (r impersonationRequests) ListByUser(_ context.Context, realmID, userID string, limit int) ([]port.ImpersonationRequest, error) {
	return r.newest(limit, func(x port.ImpersonationRequest) bool { return x.RealmID == realmID && x.UserID == userID }), nil
}

func (r impersonationRequests) ListByRequester(_ context.Context, realmID, requesterID string, limit int) ([]port.ImpersonationRequest, error) {
	return r.newest(limit, func(x port.ImpersonationRequest) bool { return x.RealmID == realmID && x.RequesterID == requesterID }), nil
}

func (r impersonationRequests) DeleteByUser(_ context.Context, realmID, userID string) (int, error) {
	n := 0
	eraseWhere(r.t, r.t.s.impersonationRequests, func(x port.ImpersonationRequest) bool {
		ok := x.RealmID == realmID && (x.UserID == userID || x.RequesterID == userID)
		if ok {
			n++
		}
		return ok
	})
	return n, nil
}

func (r impersonationRequests) Count(context.Context) (int, error) {
	return len(r.t.s.impersonationRequests), nil
}

func (r impersonationRequests) Purge(_ context.Context, limit int) (int, error) {
	ids := make([]string, 0, len(r.t.s.impersonationRequests))
	for id := range r.t.s.impersonationRequests {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) > limit {
		ids = ids[:max(limit, 0)]
	}
	for _, id := range ids {
		deleteKey(r.t, r.t.s.impersonationRequests, id)
	}
	return len(ids), nil
}
