package sqlite

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// accessReviews はアクセスの棚卸し（authz_access_reviews・authz_access_review_items。ADR 0139）。
type accessReviews struct{ q *db.Queries }

func toAccessReview(r db.AuthzAccessReview) (port.AccessReview, error) {
	var p times
	x := port.AccessReview{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, OrgID: r.OrgID, Name: r.Name,
		Unreviewed: port.AccessReviewDefault(r.Unreviewed), Status: port.AccessReviewStatus(r.Status), CreatedByType: r.CreatedByType,
		CreatedBy: r.CreatedBy, CreatedAt: p.at(r.CreatedAt), DueAt: p.at(r.DueAt), ClosedAt: p.null(r.ClosedAt)}
	return x, p.err
}

func toAccessReviewItem(r db.AuthzAccessReviewItem) (port.AccessReviewItem, error) {
	var p times
	x := port.AccessReviewItem{RealmID: r.RealmID, ReviewID: r.ReviewID, Seq: int(r.Seq), Kind: port.AccessReviewKind(r.Kind), BindingID: r.BindingID,
		Role: r.Role, RoleName: r.RoleName, ResourceType: r.ResourceType, ResourceID: r.ResourceID, GroupID: r.GroupID, GroupName: r.GroupName,
		PrincipalType: port.PrincipalType(r.PrincipalType), PrincipalID: r.PrincipalID, Valid: p.period(r.ValidFrom, r.ValidUntil),
		GrantedAt: p.at(r.GrantedAt), State: port.AccessReviewState(r.State), DecidedByType: r.DecidedByType, DecidedBy: r.DecidedBy,
		DecidedAt: p.null(r.DecidedAt), Comment: r.Comment}
	return x, p.err
}

func (r accessReviews) Create(ctx context.Context, x port.AccessReview, items []port.AccessReviewItem) error {
	if err := r.q.CreateAccessReview(ctx, db.CreateAccessReviewParams{ID: x.ID, PublicID: x.PublicID, RealmID: x.RealmID, OrgID: x.OrgID, Name: x.Name,
		Unreviewed: string(x.Unreviewed), Status: string(x.Status), CreatedByType: x.CreatedByType, CreatedBy: x.CreatedBy,
		CreatedAt: formatTime(x.CreatedAt), DueAt: formatTime(x.DueAt), ClosedAt: nullTime(x.ClosedAt)}); err != nil {
		return mapErr(err)
	}
	for _, i := range items {
		if err := r.q.CreateAccessReviewItem(ctx, db.CreateAccessReviewItemParams{RealmID: x.RealmID, ReviewID: x.ID, Seq: int64(i.Seq), Kind: string(i.Kind),
			BindingID: i.BindingID, Role: i.Role, RoleName: i.RoleName, ResourceType: i.ResourceType, ResourceID: i.ResourceID, GroupID: i.GroupID,
			GroupName: i.GroupName, PrincipalType: string(i.PrincipalType), PrincipalID: i.PrincipalID, ValidFrom: nullTime(i.Valid.From),
			ValidUntil: nullTime(i.Valid.Until), GrantedAt: formatTime(i.GrantedAt), State: string(i.State), DecidedByType: i.DecidedByType,
			DecidedBy: i.DecidedBy, DecidedAt: nullTime(i.DecidedAt), Comment: i.Comment}); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

func (r accessReviews) Get(ctx context.Context, realmID, orgID, publicID string) (port.AccessReview, error) {
	row, err := r.q.GetAccessReview(ctx, db.GetAccessReviewParams{RealmID: realmID, OrgID: orgID, PublicID: publicID})
	return one(row, err, toAccessReview)
}

func (r accessReviews) GetByPublicID(ctx context.Context, realmID, publicID string) (port.AccessReview, error) {
	row, err := r.q.GetAccessReviewByPublicID(ctx, db.GetAccessReviewByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toAccessReview)
}

func (r accessReviews) List(ctx context.Context, realmID, orgID string, limit int) ([]port.AccessReview, error) {
	rs, err := r.q.ListAccessReviews(ctx, db.ListAccessReviewsParams{RealmID: realmID, OrgID: orgID, Lim: int64(limit)})
	return rows(rs, err, toAccessReview)
}

func (r accessReviews) Close(ctx context.Context, realmID, id string, status port.AccessReviewStatus, at time.Time) error {
	n, err := r.q.CloseAccessReview(ctx, db.CloseAccessReviewParams{Status: string(status), ClosedAt: nullTime(&at), RealmID: realmID, ID: id})
	return affected(n, err, "access review")
}

func (r accessReviews) ListItems(ctx context.Context, realmID, reviewID string, state port.AccessReviewState, after, limit int) ([]port.AccessReviewItem, error) {
	if state == "" {
		rs, err := r.q.ListAccessReviewItems(ctx, db.ListAccessReviewItemsParams{RealmID: realmID, ReviewID: reviewID, After: int64(after), Lim: int64(limit)})
		return rows(rs, err, toAccessReviewItem)
	}
	rs, err := r.q.ListAccessReviewItemsByState(ctx, db.ListAccessReviewItemsByStateParams{RealmID: realmID, ReviewID: reviewID, State: string(state),
		After: int64(after), Lim: int64(limit)})
	return rows(rs, err, toAccessReviewItem)
}

func (r accessReviews) GetItem(ctx context.Context, realmID, reviewID string, seq int) (port.AccessReviewItem, error) {
	row, err := r.q.GetAccessReviewItem(ctx, db.GetAccessReviewItemParams{RealmID: realmID, ReviewID: reviewID, Seq: int64(seq)})
	return one(row, err, toAccessReviewItem)
}

func (r accessReviews) SetDecision(ctx context.Context, i port.AccessReviewItem) error {
	n, err := r.q.SetAccessReviewDecision(ctx, db.SetAccessReviewDecisionParams{State: string(i.State), DecidedByType: i.DecidedByType, DecidedBy: i.DecidedBy,
		DecidedAt: nullTime(i.DecidedAt), Comment: i.Comment, RealmID: i.RealmID, ReviewID: i.ReviewID, Seq: int64(i.Seq)})
	return affected(n, err, "access review item")
}

func (r accessReviews) CountItems(ctx context.Context, realmID, reviewID string) (map[port.AccessReviewState]int, error) {
	rs, err := r.q.CountAccessReviewItemsByState(ctx, db.CountAccessReviewItemsByStateParams{RealmID: realmID, ReviewID: reviewID})
	if err != nil {
		return nil, mapErr(err)
	}
	out := make(map[port.AccessReviewState]int, len(rs))
	for _, x := range rs {
		out[port.AccessReviewState(x.State)] = int(x.N)
	}
	return out, nil
}

func (r accessReviews) DeleteByOrg(ctx context.Context, realmID, orgID string) error {
	if err := r.q.DeleteOrgAccessReviewItems(ctx, db.DeleteOrgAccessReviewItemsParams{RealmID: realmID, OrgID: orgID}); err != nil {
		return mapErr(err)
	}
	return mapErr(r.q.DeleteOrgAccessReviews(ctx, db.DeleteOrgAccessReviewsParams{RealmID: realmID, OrgID: orgID}))
}

func (r accessReviews) Count(ctx context.Context) (int, error) {
	a, err := r.q.CountAccessReviews(ctx)
	if err != nil {
		return 0, mapErr(err)
	}
	b, err := r.q.CountAccessReviewItems(ctx)
	return int(a + b), mapErr(err)
}

func (r accessReviews) Purge(ctx context.Context, limit int) (int, error) {
	n, err := r.q.PurgeAccessReviewItems(ctx, int64(limit))
	if err != nil || int(n) == limit {
		return int(n), mapErr(err)
	}
	m, err := r.q.PurgeAccessReviews(ctx, int64(limit)-n)
	return int(n + m), mapErr(err)
}
