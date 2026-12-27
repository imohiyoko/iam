package sqlite

import (
	"context"
	"encoding/json"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// impersonationRequests はなりすましの依頼（authn_impersonation_requests。ADR 0135）。
type impersonationRequests struct{ q *db.Queries }

func toImpersonationRequest(r db.AuthnImpersonationRequest) (port.ImpersonationRequest, error) {
	var p times
	x := port.ImpersonationRequest{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, RequesterID: r.RequesterID, UserID: r.UserID,
		ClientID: r.ClientID, Reason: r.Reason, Reference: r.Reference, Approval: r.Approval, Window: time.Duration(r.WindowSeconds) * time.Second,
		CreatedAt: p.at(r.CreatedAt), PendingUntil: p.at(r.PendingUntil), ApprovedAt: p.null(r.ApprovedAt), EndsAt: p.null(r.EndsAt),
		ConsentedAt: p.null(r.ConsentedAt), DeniedAt: p.null(r.DeniedAt), RevokedAt: p.null(r.RevokedAt), RevokedBy: r.RevokedBy,
		NotifyHoldUntil: p.null(r.NotifyHoldUntil)}
	if p.err != nil {
		return x, p.err
	}
	if err := json.Unmarshal([]byte(r.Approvals), &x.Approvals); err != nil {
		return x, err
	}
	if len(x.Approvals) == 0 {
		x.Approvals = nil
	}
	return x, nil
}

func impersonationApprovals(a []port.ImpersonationApproval) (string, error) {
	if a == nil {
		a = []port.ImpersonationApproval{}
	}
	b, err := json.Marshal(a)
	return string(b), err
}

func (r impersonationRequests) Create(ctx context.Context, x port.ImpersonationRequest) error {
	approvals, err := impersonationApprovals(x.Approvals)
	if err != nil {
		return err
	}
	return mapErr(r.q.CreateImpersonationRequest(ctx, db.CreateImpersonationRequestParams{ID: x.ID, PublicID: x.PublicID, RealmID: x.RealmID,
		RequesterID: x.RequesterID, UserID: x.UserID, ClientID: x.ClientID, Reason: x.Reason, Reference: x.Reference, Approval: x.Approval,
		WindowSeconds: int64(x.Window / time.Second), Approvals: approvals, CreatedAt: formatTime(x.CreatedAt),
		PendingUntil: formatTime(x.PendingUntil), ApprovedAt: nullTime(x.ApprovedAt), EndsAt: nullTime(x.EndsAt),
		ConsentedAt: nullTime(x.ConsentedAt), DeniedAt: nullTime(x.DeniedAt), RevokedAt: nullTime(x.RevokedAt), RevokedBy: x.RevokedBy,
		NotifyHoldUntil: nullTime(x.NotifyHoldUntil)}))
}

func (r impersonationRequests) Get(ctx context.Context, realmID, id string) (port.ImpersonationRequest, error) {
	row, err := r.q.GetImpersonationRequest(ctx, db.GetImpersonationRequestParams{RealmID: realmID, ID: id})
	return one(row, err, toImpersonationRequest)
}

func (r impersonationRequests) GetByPublicID(ctx context.Context, realmID, publicID string) (port.ImpersonationRequest, error) {
	row, err := r.q.GetImpersonationRequestByPublicID(ctx, db.GetImpersonationRequestByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toImpersonationRequest)
}

func (r impersonationRequests) Update(ctx context.Context, x port.ImpersonationRequest) error {
	approvals, err := impersonationApprovals(x.Approvals)
	if err != nil {
		return err
	}
	n, err := r.q.UpdateImpersonationRequest(ctx, db.UpdateImpersonationRequestParams{Approvals: approvals, ApprovedAt: nullTime(x.ApprovedAt),
		EndsAt: nullTime(x.EndsAt), ConsentedAt: nullTime(x.ConsentedAt), DeniedAt: nullTime(x.DeniedAt), RevokedAt: nullTime(x.RevokedAt),
		RevokedBy: x.RevokedBy, RealmID: x.RealmID, ID: x.ID})
	return affected(n, err, "impersonation request")
}

func (r impersonationRequests) Latest(ctx context.Context, realmID, requesterID, userID, clientID string) (port.ImpersonationRequest, error) {
	row, err := r.q.LatestImpersonationRequest(ctx, db.LatestImpersonationRequestParams{RealmID: realmID, RequesterID: requesterID,
		UserID: userID, ClientID: clientID})
	return one(row, err, toImpersonationRequest)
}

func (r impersonationRequests) ListByUser(ctx context.Context, realmID, userID string, limit int) ([]port.ImpersonationRequest, error) {
	rs, err := r.q.ListImpersonationRequestsByUser(ctx, db.ListImpersonationRequestsByUserParams{RealmID: realmID, UserID: userID, Lim: int64(limit)})
	return rows(rs, err, toImpersonationRequest)
}

func (r impersonationRequests) ListByRequester(ctx context.Context, realmID, requesterID string, limit int) ([]port.ImpersonationRequest, error) {
	rs, err := r.q.ListImpersonationRequestsByRequester(ctx, db.ListImpersonationRequestsByRequesterParams{RealmID: realmID,
		RequesterID: requesterID, Lim: int64(limit)})
	return rows(rs, err, toImpersonationRequest)
}

func (r impersonationRequests) DeleteByUser(ctx context.Context, realmID, userID string) (int, error) {
	n, err := r.q.DeleteImpersonationRequestsByUser(ctx, db.DeleteImpersonationRequestsByUserParams{RealmID: realmID, UserID: userID})
	return int(n), mapErr(err)
}

func (r impersonationRequests) Count(ctx context.Context) (int, error) {
	n, err := r.q.CountImpersonationRequests(ctx)
	return int(n), mapErr(err)
}

func (r impersonationRequests) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeImpersonationRequests(ctx, int64(limit))
	return int(n), mapErr(err)
}
