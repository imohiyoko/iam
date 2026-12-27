package app

import (
	"context"
	"net/http"
	"slices"

	"github.com/imohiyoko/iam/authz/manage"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// アクセスの棚卸し（フィーチャー access_review。ADR 0139）の API。処理は authz/manage の review.go。

// maxListedReviews は一覧に出す棚卸しの数。
const maxListedReviews = 100

var errInvalidRequest = errs.WithCode(errs.KindInvalid, "invalid_request", "invalid request")

// orgReview は棚卸しの操作を orgAuthz で実行する。フィーチャーが止まっていれば 404。
func (s publicServer) orgReview(ctx context.Context, orgPublicID string, noBody bool, fn authzFunc) (int, publicapi.Error, error) {
	if _, ok := authFrom(ctx); ok && !s.a.plan.IsActive(feature.AccessReview) {
		return http.StatusNotFound, publicapi.Error(notFound()), nil
	}
	return s.orgAuthz(ctx, orgPublicID, role.PermOrgRoles, noBody, fn)
}

func reviewOut(r port.AccessReview, counts map[port.AccessReviewState]int) publicapi.AccessReview {
	out := publicapi.AccessReview{Id: r.PublicID, Name: r.Name, Status: publicapi.AccessReviewStatus(r.Status),
		Unreviewed: publicapi.AccessReviewUnreviewed(r.Unreviewed), CreatedBy: optional(r.CreatedBy), CreatedAt: r.CreatedAt, DueAt: r.DueAt, ClosedAt: r.ClosedAt}
	if counts != nil {
		items := make(map[string]int, len(counts))
		for k, n := range counts {
			items[string(k)] = n
		}
		out.Items = &items
	}
	return out
}

func reviewItemOut(i port.AccessReviewItem) publicapi.AccessReviewItem {
	return publicapi.AccessReviewItem{Number: i.Seq, Kind: publicapi.AccessReviewItemKind(i.Kind), State: publicapi.AccessReviewItemState(i.State),
		PrincipalType: string(i.PrincipalType), PrincipalId: i.PrincipalID, BindingId: optional(i.BindingID), Role: optional(i.Role),
		RoleName: optional(i.RoleName), ResourceType: optional(i.ResourceType), ResourceId: optional(i.ResourceID), GroupId: optional(i.GroupID),
		GroupName: optional(i.GroupName), GrantedAt: i.GrantedAt, ValidFrom: i.Valid.From, ValidUntil: i.Valid.Until,
		DecidedBy: optional(i.DecidedBy), DecidedAt: i.DecidedAt, Comment: optional(i.Comment)}
}

// reviewWithCounts は棚卸しに、結果ごとの項目の数を付ける。
func reviewWithCounts(ctx context.Context, tx port.Tx, r port.AccessReview) (publicapi.AccessReview, error) {
	counts, err := tx.AccessReviews().CountItems(ctx, r.RealmID, r.ID)
	if err != nil {
		return publicapi.AccessReview{}, err
	}
	return reviewOut(r, counts), nil
}

func (a *App) listReviews(ctx context.Context, tx port.Tx, c authzCall) ([]publicapi.AccessReview, error) {
	if err := a.manage.AuthorizeReview(ctx, tx, c.sc, c.ac); err != nil {
		return nil, err
	}
	rs, err := tx.AccessReviews().List(ctx, c.sc.RealmID, c.sc.OrgID, maxListedReviews)
	if err != nil {
		return nil, err
	}
	out := make([]publicapi.AccessReview, 0, len(rs))
	for _, r := range rs {
		out = append(out, reviewOut(r, nil))
	}
	return out, nil
}

func (a *App) startReview(ctx context.Context, tx port.Tx, c authzCall, in publicapi.AccessReviewInput) (publicapi.AccessReview, error) {
	r, err := a.manage.StartReview(ctx, tx, c.sc, c.ac, in.Name, in.DueAt, port.AccessReviewDefault(in.Unreviewed))
	if err != nil {
		return publicapi.AccessReview{}, err
	}
	return reviewWithCounts(ctx, tx, r)
}

func (a *App) getReview(ctx context.Context, tx port.Tx, c authzCall, publicID string) (publicapi.AccessReview, error) {
	r, err := a.manage.Review(ctx, tx, c.sc, c.ac, publicID)
	if err != nil {
		return publicapi.AccessReview{}, err
	}
	return reviewWithCounts(ctx, tx, r)
}

var reviewStates = []port.AccessReviewState{port.ReviewPending, port.ReviewKept, port.ReviewRemoved, port.ReviewGone, port.ReviewUnreviewedKept,
	port.ReviewUnreviewedRemoved}

func (a *App) listReviewItems(ctx context.Context, tx port.Tx, c authzCall, publicID string, p publicapi.ListMyOrgAccessReviewItemsParams) (publicapi.AccessReviewItems, error) {
	limit, ok := pageLimit(p.Limit)
	var state port.AccessReviewState
	if p.State != nil {
		state = port.AccessReviewState(*p.State)
		ok = ok && slices.Contains(reviewStates, state)
	}
	after := 0
	if p.After != nil {
		after = *p.After
	}
	if !ok || after < 0 {
		return publicapi.AccessReviewItems{}, errInvalidRequest
	}
	r, err := a.manage.Review(ctx, tx, c.sc, c.ac, publicID)
	if err != nil {
		return publicapi.AccessReviewItems{}, err
	}
	// 1件多く読んで、続きがあるかを決める。
	xs, err := tx.AccessReviews().ListItems(ctx, r.RealmID, r.ID, state, after, limit+1)
	if err != nil {
		return publicapi.AccessReviewItems{}, err
	}
	more := len(xs) > limit
	out := reviewItemsOut(xs[:min(limit, len(xs))])
	if more {
		out.NextCursor = &xs[limit-1].Seq
	}
	return out, nil
}

func reviewItemsOut(xs []port.AccessReviewItem) publicapi.AccessReviewItems {
	out := publicapi.AccessReviewItems{Items: make([]publicapi.AccessReviewItem, 0, len(xs))}
	for _, x := range xs {
		out.Items = append(out.Items, reviewItemOut(x))
	}
	return out
}

func (a *App) decideReviewItems(ctx context.Context, tx port.Tx, c authzCall, publicID string, in publicapi.AccessReviewDecision) (publicapi.AccessReviewItems, error) {
	if in.Decision != publicapi.AccessReviewDecisionDecisionKeep && in.Decision != publicapi.AccessReviewDecisionDecisionRemove {
		return publicapi.AccessReviewItems{}, manage.ErrInvalidDecision
	}
	comment := ""
	if in.Comment != nil {
		comment = *in.Comment
	}
	xs, err := a.manage.Decide(ctx, tx, c.sc, c.ac, publicID, in.Items, in.Decision == publicapi.AccessReviewDecisionDecisionKeep, comment)
	if err != nil {
		return publicapi.AccessReviewItems{}, err
	}
	return reviewItemsOut(xs), nil
}

func (a *App) endReview(ctx context.Context, tx port.Tx, c authzCall, publicID string,
	end func(context.Context, port.Tx, manage.Scope, manage.Actor, string) (port.AccessReview, error)) (publicapi.AccessReview, error) {
	r, err := end(ctx, tx, c.sc, c.ac, publicID)
	if err != nil {
		return publicapi.AccessReview{}, err
	}
	return reviewWithCounts(ctx, tx, r)
}

func (s publicServer) ListMyOrgAccessReviews(ctx context.Context, req publicapi.ListMyOrgAccessReviewsRequestObject) (publicapi.ListMyOrgAccessReviewsResponseObject, error) {
	var out []publicapi.AccessReview
	st, e, err := s.orgReview(ctx, req.Id, false, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.listReviews(ctx, tx, c)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgAccessReviews200JSONResponse{Reviews: out}, nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgAccessReviews401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgAccessReviews403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgAccessReviews404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) StartMyOrgAccessReview(ctx context.Context, req publicapi.StartMyOrgAccessReviewRequestObject) (publicapi.StartMyOrgAccessReviewResponseObject, error) {
	var out publicapi.AccessReview
	st, e, err := s.orgReview(ctx, req.Id, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.startReview(ctx, tx, c, *req.Body)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.StartMyOrgAccessReview201JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.StartMyOrgAccessReview400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.StartMyOrgAccessReview401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.StartMyOrgAccessReview403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.StartMyOrgAccessReview404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.StartMyOrgAccessReview409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) GetMyOrgAccessReview(ctx context.Context, req publicapi.GetMyOrgAccessReviewRequestObject) (publicapi.GetMyOrgAccessReviewResponseObject, error) {
	var out publicapi.AccessReview
	st, e, err := s.orgReview(ctx, req.Id, false, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.getReview(ctx, tx, c, req.ReviewId)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.GetMyOrgAccessReview200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.GetMyOrgAccessReview401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.GetMyOrgAccessReview403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.GetMyOrgAccessReview404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) ListMyOrgAccessReviewItems(ctx context.Context, req publicapi.ListMyOrgAccessReviewItemsRequestObject) (publicapi.ListMyOrgAccessReviewItemsResponseObject, error) {
	var out publicapi.AccessReviewItems
	st, e, err := s.orgReview(ctx, req.Id, false, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.listReviewItems(ctx, tx, c, req.ReviewId, req.Params)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgAccessReviewItems200JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.ListMyOrgAccessReviewItems400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgAccessReviewItems401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgAccessReviewItems403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgAccessReviewItems404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) DecideMyOrgAccessReviewItems(ctx context.Context, req publicapi.DecideMyOrgAccessReviewItemsRequestObject) (publicapi.DecideMyOrgAccessReviewItemsResponseObject, error) {
	var out publicapi.AccessReviewItems
	st, e, err := s.orgReview(ctx, req.Id, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.decideReviewItems(ctx, tx, c, req.ReviewId, *req.Body)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.DecideMyOrgAccessReviewItems200JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.DecideMyOrgAccessReviewItems400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.DecideMyOrgAccessReviewItems401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.DecideMyOrgAccessReviewItems403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.DecideMyOrgAccessReviewItems404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.DecideMyOrgAccessReviewItems409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) CompleteMyOrgAccessReview(ctx context.Context, req publicapi.CompleteMyOrgAccessReviewRequestObject) (publicapi.CompleteMyOrgAccessReviewResponseObject, error) {
	var out publicapi.AccessReview
	st, e, err := s.orgReview(ctx, req.Id, false, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.endReview(ctx, tx, c, req.ReviewId, s.a.manage.CompleteReview)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.CompleteMyOrgAccessReview200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.CompleteMyOrgAccessReview401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.CompleteMyOrgAccessReview403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.CompleteMyOrgAccessReview404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.CompleteMyOrgAccessReview409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) CancelMyOrgAccessReview(ctx context.Context, req publicapi.CancelMyOrgAccessReviewRequestObject) (publicapi.CancelMyOrgAccessReviewResponseObject, error) {
	var out publicapi.AccessReview
	st, e, err := s.orgReview(ctx, req.Id, false, func(ctx context.Context, tx port.Tx, c authzCall) (err error) {
		out, err = s.a.endReview(ctx, tx, c, req.ReviewId, s.a.manage.CancelReview)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.CancelMyOrgAccessReview200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.CancelMyOrgAccessReview401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.CancelMyOrgAccessReview403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.CancelMyOrgAccessReview404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.CancelMyOrgAccessReview409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}
