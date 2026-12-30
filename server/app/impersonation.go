package app

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// なりすまし（代理ログイン）の依頼（フィーチャー impersonation。ADR 0135）。依頼の状態と承認の判定は authn/provider が持ち、
// ここは権限・outranks・step-up と API の組み立てを持つ。

const (
	maxAdminImpersonationList = 100
	maxMyImpersonationList    = 50
)

var errImpersonationListFilter = errs.WithCode(errs.KindInvalid, "invalid_request", "exactly one of user_id and requester_id is required")

// impersonationOff はフィーチャー impersonation が動いていなければ 404 impersonation_disabled を返す。
func (s adminServer) impersonationOff() (outcome, bool) {
	if s.a.tokens.Impersonation == nil {
		return failed(http.StatusNotFound, "impersonation_disabled"), true
	}
	return outcome{}, false
}

// impersonationOp は管理 API の依頼の操作の共通の手順：権限、フィーチャー、トランザクション、エラーの応答。
func (s adminServer) impersonationOp(ctx context.Context, perm string, fn func(ctx context.Context, tx port.Tx, p adminPrincipal) error) (outcome, error) {
	p, d, err := s.a.authorize(ctx, perm)
	if o, ok, err := outcomeOf(d, err); !ok {
		return o, err
	}
	if o, off := s.impersonationOff(); off {
		return o, nil
	}
	// 依頼者・承認者はユーザー（運営者）だけ。サービスアカウントは依頼を扱えない。
	if p.Type != port.PrincipalUser {
		return failed(http.StatusForbidden, errs.CodePermissionDenied), nil
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error { return fn(ctx, tx, p) })
	if o, err := unwrapOutcome(outcome{}, err); o.status != 0 {
		return o, err
	}
	if o, ok, err := outcomeOf(nil, err); !ok {
		return o, err
	}
	return outcome{status: http.StatusOK}, nil
}

// impersonationView は管理 API に返す依頼。
func (s adminServer) impersonationView(ctx context.Context, tx port.Tx, r port.ImpersonationRequest) (adminapi.ImpersonationRequest, error) {
	now := s.a.deps.Clock.Now()
	pub := func(userID string) (string, error) {
		u, err := tx.Users().Get(ctx, s.a.realm.ID, userID)
		if errors.Is(err, errs.NotFound) {
			return "", nil // 消去したユーザー（承認者）
		}
		return u.PublicID, err
	}
	target, err := pub(r.UserID)
	if err != nil {
		return adminapi.ImpersonationRequest{}, err
	}
	requester, err := pub(r.RequesterID)
	if err != nil {
		return adminapi.ImpersonationRequest{}, err
	}
	clientID := ""
	cl, err := tx.Clients().Get(ctx, s.a.realm.ID, r.ClientID)
	switch {
	case err == nil:
		clientID = cl.PublicID
	case !errors.Is(err, errs.NotFound):
		return adminapi.ImpersonationRequest{}, err
	}
	v := adminapi.ImpersonationRequest{Id: r.PublicID, UserId: target, ClientId: clientID, RequesterId: requester, Reason: r.Reason,
		Approval: adminapi.ImpersonationRequestApproval(r.Approval), Status: adminapi.ImpersonationRequestStatus(provider.ImpersonationStatus(r, now)),
		WindowSeconds: int64(r.Window / time.Second), CreatedAt: r.CreatedAt, PendingUntil: r.PendingUntil, ApprovedAt: r.ApprovedAt,
		EndsAt: r.EndsAt, ConsentedAt: r.ConsentedAt, DeniedAt: r.DeniedAt, RevokedAt: r.RevokedAt, NotifyHoldUntil: r.NotifyHoldUntil,
		Approvals: []adminapi.ImpersonationApproval{}}
	if r.Reference != "" {
		v.Reference = new(r.Reference)
	}
	if r.RevokedBy != "" {
		v.RevokedBy = new(r.RevokedBy)
	}
	for _, a := range r.Approvals {
		id, err := pub(a.UserID)
		if err != nil {
			return adminapi.ImpersonationRequest{}, err
		}
		v.Approvals = append(v.Approvals, adminapi.ImpersonationApproval{UserId: id, At: a.At})
	}
	if r.Approval == port.ImpersonationApprovalOperators {
		v.ApprovalsRequired = new(s.a.tokens.Impersonation.Requests.Approvers)
	}
	return v, nil
}

// impersonationRequest は管理 API の依頼を公開 ID で引く。
func (s adminServer) impersonationRequest(ctx context.Context, tx port.Tx, publicID string) (port.ImpersonationRequest, error) {
	return tx.ImpersonationRequests().GetByPublicID(ctx, s.a.realm.ID, publicID)
}

func (s adminServer) CreateImpersonationRequest(ctx context.Context, req adminapi.CreateImpersonationRequestRequestObject) (adminapi.CreateImpersonationRequestResponseObject, error) {
	var out adminapi.ImpersonationRequest
	o, err := s.impersonationOp(ctx, role.PermUsersImpersonate, func(ctx context.Context, tx port.Tx, p adminPrincipal) error {
		b := req.Body
		if b == nil {
			return errs.WithCode(errs.KindInvalid, "invalid_request", "body is required")
		}
		requester, err := tx.Users().Get(ctx, s.a.realm.ID, p.ID)
		if err != nil {
			return err
		}
		cl, err := tx.Clients().GetByPublicID(ctx, s.a.realm.ID, b.ClientId)
		if errors.Is(err, errs.NotFound) {
			return provider.ErrImpersonationClient
		}
		if err != nil {
			return err
		}
		target, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, b.UserId)
		if errors.Is(err, errs.NotFound) {
			return provider.ErrImpersonationTarget
		}
		if err != nil {
			return err
		}
		// 自分より強いロールの本人には依頼できない（拒んだ理由は、無い本人と同じ 404 に揃える。ADR 0022）。
		if err := s.a.outranks(ctx, tx, p, target.ID); errors.Is(err, errOutranked) {
			return provider.ErrImpersonationTarget
		} else if err != nil {
			return err
		}
		in := provider.NewImpersonationRequest{Requester: requester, Target: target, Client: cl, Reason: b.Reason, Reference: deref(b.Reference),
			Approval: string(b.Approval), Window: time.Duration(deref(b.WindowSeconds)) * time.Second, NotifyHoldUntil: b.NotifyHoldUntil}
		r, err := s.a.tokens.CreateImpersonationRequest(ctx, tx, in, p.Actor, requestID(ctx))
		if err != nil {
			return err
		}
		out, err = s.impersonationView(ctx, tx, r)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.CreateImpersonationRequest201JSONResponse(out), nil
	case o.status == http.StatusBadRequest:
		return adminapi.CreateImpersonationRequest400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.CreateImpersonationRequest401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.CreateImpersonationRequest403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.CreateImpersonationRequest404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.CreateImpersonationRequest409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) ListImpersonationRequests(ctx context.Context, req adminapi.ListImpersonationRequestsRequestObject) (adminapi.ListImpersonationRequestsResponseObject, error) {
	out := adminapi.ImpersonationRequests{Requests: []adminapi.ImpersonationRequest{}}
	o, err := s.impersonationOp(ctx, role.PermUsersImpersonate, func(ctx context.Context, tx port.Tx, _ adminPrincipal) error {
		userID, requesterID := deref(req.Params.UserId), deref(req.Params.RequesterId)
		if (userID == "") == (requesterID == "") {
			return errImpersonationListFilter
		}
		var rs []port.ImpersonationRequest
		if userID != "" {
			u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, userID)
			if err != nil {
				return err
			}
			if rs, err = tx.ImpersonationRequests().ListByUser(ctx, s.a.realm.ID, u.ID, maxAdminImpersonationList); err != nil {
				return err
			}
		} else {
			u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, requesterID)
			if err != nil {
				return err
			}
			if rs, err = tx.ImpersonationRequests().ListByRequester(ctx, s.a.realm.ID, u.ID, maxAdminImpersonationList); err != nil {
				return err
			}
		}
		for _, r := range rs {
			v, err := s.impersonationView(ctx, tx, r)
			if err != nil {
				return err
			}
			out.Requests = append(out.Requests, v)
		}
		return nil
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ListImpersonationRequests200JSONResponse(out), nil
	case o.status == http.StatusBadRequest:
		return adminapi.ListImpersonationRequests400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ListImpersonationRequests401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.ListImpersonationRequests403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ListImpersonationRequests404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) GetImpersonationRequest(ctx context.Context, req adminapi.GetImpersonationRequestRequestObject) (adminapi.GetImpersonationRequestResponseObject, error) {
	var out adminapi.ImpersonationRequest
	o, err := s.impersonationOp(ctx, role.PermUsersImpersonate, func(ctx context.Context, tx port.Tx, _ adminPrincipal) error {
		r, err := s.impersonationRequest(ctx, tx, req.Id)
		if err != nil {
			return err
		}
		out, err = s.impersonationView(ctx, tx, r)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GetImpersonationRequest200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GetImpersonationRequest401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.GetImpersonationRequest403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GetImpersonationRequest404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

// impersonationStepUp は、承認する運営者がなりすましと同じ step-up（直近の認証と要素の数）を満たすかを確かめる。PAT は
// 認証の時刻を持たないので承認には使えない。
func (s adminServer) impersonationStepUp(p adminPrincipal) bool {
	im := s.a.cfg.OIDC.Impersonation
	if p.PAT || p.Context == nil {
		return false
	}
	return s.a.deps.Clock.Now().Sub(p.AuthenticatedAt) <= im.MaxAuthAge.D() && p.Context.Factors >= im.MinFactors
}

func (s adminServer) ApproveImpersonationRequest(ctx context.Context, req adminapi.ApproveImpersonationRequestRequestObject) (adminapi.ApproveImpersonationRequestResponseObject, error) {
	var out adminapi.ImpersonationRequest
	o, err := s.impersonationOp(ctx, role.PermUsersApproveImpersonation, func(ctx context.Context, tx port.Tx, p adminPrincipal) error {
		if !s.impersonationStepUp(p) {
			noteStepUp(ctx, check.StepUp{MaxAge: max(int(s.a.cfg.OIDC.Impersonation.MaxAuthAge.D()/time.Second), 1), AAL: s.a.cfg.OIDC.Impersonation.MinFactors})
			return outcomeError{failed(http.StatusUnauthorized, "reauthentication_required")}
		}
		r, err := s.impersonationRequest(ctx, tx, req.Id)
		if err != nil {
			return err
		}
		approver, err := tx.Users().Get(ctx, s.a.realm.ID, p.ID)
		if err != nil {
			return err
		}
		if approver.ID != r.UserID && approver.ID != r.RequesterID {
			if err := s.a.outranks(ctx, tx, p, r.UserID); errors.Is(err, errOutranked) {
				return outcomeError{failed(http.StatusForbidden, errs.CodePermissionDenied)}
			} else if err != nil {
				return err
			}
		}
		if r, err = s.a.tokens.ApproveImpersonation(ctx, tx, r, approver, p.Actor, requestID(ctx)); err != nil {
			return err
		}
		out, err = s.impersonationView(ctx, tx, r)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ApproveImpersonationRequest200JSONResponse(out), nil
	case o.status == http.StatusBadRequest:
		return adminapi.ApproveImpersonationRequest400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ApproveImpersonationRequest401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.ApproveImpersonationRequest403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ApproveImpersonationRequest404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.ApproveImpersonationRequest409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) RevokeImpersonationRequest(ctx context.Context, req adminapi.RevokeImpersonationRequestRequestObject) (adminapi.RevokeImpersonationRequestResponseObject, error) {
	var out adminapi.ImpersonationRequest
	o, err := s.impersonationOp(ctx, role.PermUsersImpersonate, func(ctx context.Context, tx port.Tx, p adminPrincipal) error {
		r, err := s.impersonationRequest(ctx, tx, req.Id)
		if err != nil {
			return err
		}
		if r, err = s.a.tokens.RevokeImpersonation(ctx, tx, r, p.Actor, requestID(ctx)); err != nil {
			return err
		}
		out, err = s.impersonationView(ctx, tx, r)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.RevokeImpersonationRequest200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.RevokeImpersonationRequest401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.RevokeImpersonationRequest403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.RevokeImpersonationRequest404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.RevokeImpersonationRequest409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

// ---------------------------------------------------------------------------
// 本人の API。

// myImpersonationView は本人に返す依頼。依頼した運営者は返さない（本人以外の行為者は見せない。ADR 0132）。
func (s publicServer) myImpersonationView(ctx context.Context, tx port.Tx, r port.ImpersonationRequest) (publicapi.MyImpersonationRequest, error) {
	v := publicapi.MyImpersonationRequest{Id: r.PublicID, Reason: r.Reason, Approval: publicapi.MyImpersonationRequestApproval(r.Approval),
		Status:        publicapi.MyImpersonationRequestStatus(provider.ImpersonationStatus(r, s.a.deps.Clock.Now())),
		WindowSeconds: int64(r.Window / time.Second), CreatedAt: r.CreatedAt, PendingUntil: r.PendingUntil, ApprovedAt: r.ApprovedAt,
		EndsAt: r.EndsAt, ConsentedAt: r.ConsentedAt, DeniedAt: r.DeniedAt, RevokedAt: r.RevokedAt}
	if r.Reference != "" {
		v.Reference = new(r.Reference)
	}
	cl, err := tx.Clients().Get(ctx, s.a.realm.ID, r.ClientID)
	switch {
	case err == nil:
		v.ClientId, v.ClientName = cl.PublicID, new(cl.Name)
	case !errors.Is(err, errs.NotFound):
		return v, err
	}
	return v, nil
}

// myImpersonation の結果。
const (
	myImpOK = iota
	myImpUnauthenticated
	myImpNotFound
	myImpConflict
	myImpBadRequest
	myImpReauth
)

// myImpersonationOp は本人の依頼の操作の共通の手順。本人の依頼でない・通知を保留している依頼は 404。
func (s publicServer) myImpersonationOp(ctx context.Context, publicID, action string,
	fn func(ctx context.Context, tx port.Tx, r port.ImpersonationRequest, au auth) (port.ImpersonationRequest, error)) (publicapi.MyImpersonationRequest, int, string, error) {
	au, ok := authFrom(ctx)
	if !ok || au.PrincipalType != port.PrincipalUser {
		return publicapi.MyImpersonationRequest{}, myImpUnauthenticated, "", nil
	}
	if s.a.tokens.Impersonation == nil {
		return publicapi.MyImpersonationRequest{}, myImpNotFound, "", nil
	}
	if action != "" && !s.recent(ctx, au, action) {
		return publicapi.MyImpersonationRequest{}, myImpReauth, "", nil
	}
	var out publicapi.MyImpersonationRequest
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		r, err := tx.ImpersonationRequests().GetByPublicID(ctx, s.a.realm.ID, publicID)
		if err != nil {
			return err
		}
		if r.UserID != au.PrincipalID || provider.NotifyHeld(r, s.a.deps.Clock.Now()) {
			return errs.New(errs.KindNotFound, "impersonation request")
		}
		if r, err = fn(ctx, tx, r, au); err != nil {
			return err
		}
		out, err = s.myImpersonationView(ctx, tx, r)
		return err
	})
	if code, ok := stateCode(err); ok {
		return out, myImpConflict, code, nil
	}
	switch {
	case errors.Is(err, errs.NotFound):
		return out, myImpNotFound, "", nil
	case errors.Is(err, errs.Invalid):
		return out, myImpBadRequest, errCode(err), nil
	case err != nil:
		return out, myImpOK, "", err
	}
	return out, myImpOK, "", nil
}

func (s publicServer) ListMyImpersonationRequests(ctx context.Context, _ publicapi.ListMyImpersonationRequestsRequestObject) (publicapi.ListMyImpersonationRequestsResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok || au.PrincipalType != port.PrincipalUser {
		return publicapi.ListMyImpersonationRequests401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.tokens.Impersonation == nil {
		return publicapi.ListMyImpersonationRequests404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	out := publicapi.ListMyImpersonationRequests200JSONResponse{Requests: []publicapi.MyImpersonationRequest{}}
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		// 通知を保留している依頼を除いた後で maxMyImpersonationList 件になるように、多めに読む。
		rs, err := tx.ImpersonationRequests().ListByUser(ctx, s.a.realm.ID, au.PrincipalID, maxAdminImpersonationList)
		if err != nil {
			return err
		}
		now := s.a.deps.Clock.Now()
		for _, r := range rs {
			if provider.NotifyHeld(r, now) {
				continue
			}
			v, err := s.myImpersonationView(ctx, tx, r)
			if err != nil {
				return err
			}
			if out.Requests = append(out.Requests, v); len(out.Requests) == maxMyImpersonationList {
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s publicServer) ApproveMyImpersonationRequest(ctx context.Context, req publicapi.ApproveMyImpersonationRequestRequestObject) (publicapi.ApproveMyImpersonationRequestResponseObject, error) {
	var window time.Duration
	if req.Body != nil {
		window = time.Duration(deref(req.Body.WindowSeconds)) * time.Second
	}
	out, r, code, err := s.myImpersonationOp(ctx, req.Id, role.ActionMeImpersonation,
		func(ctx context.Context, tx port.Tx, x port.ImpersonationRequest, au auth) (port.ImpersonationRequest, error) {
			return s.a.tokens.ConsentImpersonation(ctx, tx, x, window, au.Actor(), requestID(ctx))
		})
	switch {
	case err != nil:
		return nil, err
	case r == myImpUnauthenticated:
		return publicapi.ApproveMyImpersonationRequest401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	case r == myImpReauth:
		return publicapi.ApproveMyImpersonationRequest401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	case r == myImpNotFound:
		return publicapi.ApproveMyImpersonationRequest404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case r == myImpBadRequest:
		return publicapi.ApproveMyImpersonationRequest400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: code}}, nil
	case r == myImpConflict:
		return publicapi.ApproveMyImpersonationRequest409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: code}}, nil
	}
	return publicapi.ApproveMyImpersonationRequest200JSONResponse(out), nil
}

func (s publicServer) DenyMyImpersonationRequest(ctx context.Context, req publicapi.DenyMyImpersonationRequestRequestObject) (publicapi.DenyMyImpersonationRequestResponseObject, error) {
	out, r, code, err := s.myImpersonationOp(ctx, req.Id, "",
		func(ctx context.Context, tx port.Tx, x port.ImpersonationRequest, au auth) (port.ImpersonationRequest, error) {
			return s.a.tokens.DenyImpersonation(ctx, tx, x, au.Actor(), requestID(ctx))
		})
	switch {
	case err != nil:
		return nil, err
	case r == myImpUnauthenticated:
		return publicapi.DenyMyImpersonationRequest401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	case r == myImpNotFound:
		return publicapi.DenyMyImpersonationRequest404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case r == myImpConflict:
		return publicapi.DenyMyImpersonationRequest409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: code}}, nil
	case r != myImpOK:
		return nil, errs.New(errs.KindInternal, "unexpected result %d (%s)", r, code)
	}
	return publicapi.DenyMyImpersonationRequest200JSONResponse(out), nil
}

func (s publicServer) RevokeMyImpersonationRequest(ctx context.Context, req publicapi.RevokeMyImpersonationRequestRequestObject) (publicapi.RevokeMyImpersonationRequestResponseObject, error) {
	out, r, code, err := s.myImpersonationOp(ctx, req.Id, "",
		func(ctx context.Context, tx port.Tx, x port.ImpersonationRequest, au auth) (port.ImpersonationRequest, error) {
			// 本人が取り消せるのは、本人の承認が要る依頼だけ（本人の許諾なしの依頼は見るだけ）。
			if x.Approval != port.ImpersonationApprovalUser {
				return x, provider.ErrImpersonationWrongPath
			}
			return s.a.tokens.RevokeImpersonation(ctx, tx, x, au.Actor(), requestID(ctx))
		})
	switch {
	case err != nil:
		return nil, err
	case r == myImpUnauthenticated:
		return publicapi.RevokeMyImpersonationRequest401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	case r == myImpNotFound:
		return publicapi.RevokeMyImpersonationRequest404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case r == myImpConflict:
		return publicapi.RevokeMyImpersonationRequest409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: code}}, nil
	case r != myImpOK:
		return nil, errs.New(errs.KindInternal, "unexpected result %d (%s)", r, code)
	}
	return publicapi.RevokeMyImpersonationRequest200JSONResponse(out), nil
}
