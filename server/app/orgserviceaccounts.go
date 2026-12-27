package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// Org の管理者による、その Org のサービスアカウントの管理（フィーチャー org_service_accounts。design.md 11.2、ADR 0141）。
// 処理は管理 API と同じ authn/serviceaccount を使う。対象はいつも Org に属するものだけで、ほかの Org と realm のものは無いものとして扱う。

// orgSA は orgAuthz に、フィーチャーの確かめ（止まっていれば 404）と、変更のときの直近の本人確認を足す。
func (s publicServer) orgSA(ctx context.Context, orgPublicID string, change, noBody bool, fn authzFunc) (int, publicapi.Error, error) {
	if au, ok := authFrom(ctx); ok {
		if !s.a.plan.IsActive(feature.OrgServiceAccounts) {
			return http.StatusNotFound, publicapi.Error(notFound()), nil
		}
		if change && !s.recent(ctx, au, role.ActionMeOrgServiceAccounts) {
			return http.StatusUnauthorized, publicapi.Error(reauthRequired()), nil
		}
	}
	return s.orgAuthz(ctx, orgPublicID, role.PermOrgServiceAccounts, noBody, fn)
}

// readOrgSA は Org のサービスアカウント saID を fn に渡す。
func (s publicServer) readOrgSA(ctx context.Context, orgPublicID, saID string, fn func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error) (int, publicapi.Error, error) {
	return s.orgSA(ctx, orgPublicID, false, false, func(ctx context.Context, tx port.Tx, c authzCall) error {
		sa, err := orgServiceAccount(ctx, tx, c, saID)
		if err != nil {
			return err
		}
		return fn(ctx, tx, c, sa)
	})
}

// changeOrgSA は Org のサービスアカウント saID を、その権限をすべて持つ人の変更として fn に渡す（持たなければ 403。org:service_accounts
// だけで、強いサービスアカウントの鍵を得て昇格したり、止めたりさせない）。
func (s publicServer) changeOrgSA(ctx context.Context, orgPublicID, saID string, noBody bool, fn func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error) (int, publicapi.Error, error) {
	return s.orgSA(ctx, orgPublicID, true, noBody, func(ctx context.Context, tx port.Tx, c authzCall) error {
		sa, err := orgServiceAccount(ctx, tx, c, saID)
		if err != nil {
			return err
		}
		p := adminPrincipal{Type: c.ac.Principal.Type, ID: c.ac.Principal.ID, Context: c.ac.Context}
		err = s.a.outranksPrincipal(ctx, tx, p, check.Principal{Type: port.PrincipalServiceAccount, ID: sa.ID}, sa.OrgID)
		if errors.Is(err, errOutranked) {
			return errOrgPermission
		}
		if err != nil {
			return err
		}
		return fn(ctx, tx, c, sa)
	})
}

func orgServiceAccount(ctx context.Context, tx port.Tx, c authzCall, saID string) (port.ServiceAccount, error) {
	sa, err := tx.ServiceAccounts().Get(ctx, c.sc.RealmID, saID)
	if err == nil && (sa.OrgID != c.sc.OrgID || sa.DeletedAt != nil) {
		err = errs.New(errs.KindNotFound, "service account")
	}
	return sa, err
}

func (s publicServer) orgServiceAccountOut(ctx context.Context, tx port.Tx, sa port.ServiceAccount) (publicapi.OrgServiceAccount, error) {
	out := publicapi.OrgServiceAccount{Id: sa.ID, Name: sa.Name, ValidFrom: sa.ValidFrom, ValidUntil: sa.ValidUntil, CreatedBy: optional(sa.CreatedBy),
		CreatedAt: sa.CreatedAt, Available: true}
	if err := serviceaccount.Available(ctx, tx, sa, s.a.deps.Clock.Now()); err != nil {
		var ue *accountstate.UnavailableError
		if !errors.As(err, &ue) {
			return publicapi.OrgServiceAccount{}, err
		}
		out.Available = false
	}
	return out, nil
}

func (s publicServer) orgCredentialOut(c port.ServiceAccountCredential) publicapi.OrgServiceAccountCredential {
	now := s.a.deps.Clock.Now()
	out := publicapi.OrgServiceAccountCredential{Id: c.ID, Type: publicapi.OrgServiceAccountCredentialType(c.Type), Alg: optional(c.Alg),
		CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, RevokedAt: c.RevokedAt, Active: c.RevokedAt == nil && (c.ExpiresAt == nil || now.Before(*c.ExpiresAt))}
	if len(c.PublicKey) > 0 {
		var k map[string]any
		if json.Unmarshal(c.PublicKey, &k) == nil {
			out.PublicKey = &k
		}
	}
	return out
}

func orgServiceAccountSuspension(sp port.Suspension, now time.Time) publicapi.OrgServiceAccountSuspension {
	// サービスアカウントの ID は外部 ID（ADR 0045）。
	v := orgSuspension(sp, port.Membership{}, now)
	return publicapi.OrgServiceAccountSuspension{Id: v.Id, ServiceAccountId: sp.TargetID, Category: v.Category, Reason: v.Reason, StartsAt: v.StartsAt,
		EndsAt: v.EndsAt, Active: v.Active, CreatedAt: v.CreatedAt, LiftedAt: v.LiftedAt}
}

func (s publicServer) ListMyOrgServiceAccounts(ctx context.Context, req publicapi.ListMyOrgServiceAccountsRequestObject) (publicapi.ListMyOrgServiceAccountsResponseObject, error) {
	out := publicapi.OrgServiceAccounts{ServiceAccounts: []publicapi.OrgServiceAccount{}}
	st, e, err := s.orgSA(ctx, req.Id, false, false, func(ctx context.Context, tx port.Tx, c authzCall) error {
		limit, ok := pageLimit(req.Params.Limit)
		if !ok {
			return errInvalidRequest
		}
		// 1件多く取り、続きがあるかを知る。
		xs, err := tx.ServiceAccounts().ListByOrg(ctx, c.sc.RealmID, c.sc.OrgID, deref(req.Params.After), limit+1)
		if err != nil {
			return err
		}
		if len(xs) > limit {
			xs = xs[:limit]
			out.NextCursor = &xs[limit-1].ID
		}
		for _, sa := range xs {
			v, err := s.orgServiceAccountOut(ctx, tx, sa)
			if err != nil {
				return err
			}
			out.ServiceAccounts = append(out.ServiceAccounts, v)
		}
		return nil
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgServiceAccounts200JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.ListMyOrgServiceAccounts400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgServiceAccounts401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgServiceAccounts403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgServiceAccounts404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.ListMyOrgServiceAccounts409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) CreateMyOrgServiceAccount(ctx context.Context, req publicapi.CreateMyOrgServiceAccountRequestObject) (publicapi.CreateMyOrgServiceAccountResponseObject, error) {
	var out publicapi.OrgServiceAccount
	st, e, err := s.orgSA(ctx, req.Id, true, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall) error {
		o, err := tx.Orgs().Get(ctx, c.sc.RealmID, c.sc.OrgID)
		if err != nil {
			return err
		}
		in := serviceaccount.Input{Name: req.Body.Name, ValidFrom: req.Body.ValidFrom, ValidUntil: req.Body.ValidUntil}
		sa, err := s.a.serviceAccounts.CreateInOrg(ctx, tx, o, in, s.a.cfg.ServiceAccounts.MaxPerOrg, c.ac.Audit, c.ac.RequestID)
		if err != nil {
			return err
		}
		out, err = s.orgServiceAccountOut(ctx, tx, sa)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.CreateMyOrgServiceAccount201JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.CreateMyOrgServiceAccount400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.CreateMyOrgServiceAccount401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.CreateMyOrgServiceAccount403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.CreateMyOrgServiceAccount404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.CreateMyOrgServiceAccount409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) GetMyOrgServiceAccount(ctx context.Context, req publicapi.GetMyOrgServiceAccountRequestObject) (publicapi.GetMyOrgServiceAccountResponseObject, error) {
	var out publicapi.OrgServiceAccount
	st, e, err := s.readOrgSA(ctx, req.Id, req.ServiceAccountId, func(ctx context.Context, tx port.Tx, _ authzCall, sa port.ServiceAccount) (err error) {
		out, err = s.orgServiceAccountOut(ctx, tx, sa)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.GetMyOrgServiceAccount200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.GetMyOrgServiceAccount401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.GetMyOrgServiceAccount403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.GetMyOrgServiceAccount404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.GetMyOrgServiceAccount409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) DeleteMyOrgServiceAccount(ctx context.Context, req publicapi.DeleteMyOrgServiceAccountRequestObject) (publicapi.DeleteMyOrgServiceAccountResponseObject, error) {
	st, e, err := s.changeOrgSA(ctx, req.Id, req.ServiceAccountId, false, func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error {
		_, err := s.a.serviceAccounts.Delete(ctx, tx, sa, c.ac.Audit, c.ac.RequestID)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.DeleteMyOrgServiceAccount204Response{}, nil
	case http.StatusUnauthorized:
		return publicapi.DeleteMyOrgServiceAccount401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.DeleteMyOrgServiceAccount403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.DeleteMyOrgServiceAccount404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.DeleteMyOrgServiceAccount409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) ListMyOrgServiceAccountCredentials(ctx context.Context, req publicapi.ListMyOrgServiceAccountCredentialsRequestObject) (publicapi.ListMyOrgServiceAccountCredentialsResponseObject, error) {
	out := publicapi.OrgServiceAccountCredentials{Credentials: []publicapi.OrgServiceAccountCredential{}}
	st, e, err := s.readOrgSA(ctx, req.Id, req.ServiceAccountId, func(ctx context.Context, tx port.Tx, _ authzCall, sa port.ServiceAccount) error {
		cs, err := tx.ServiceAccounts().ListCredentials(ctx, sa.RealmID, sa.ID)
		for _, x := range cs {
			out.Credentials = append(out.Credentials, s.orgCredentialOut(x))
		}
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgServiceAccountCredentials200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgServiceAccountCredentials401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgServiceAccountCredentials403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgServiceAccountCredentials404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.ListMyOrgServiceAccountCredentials409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) CreateMyOrgServiceAccountCredential(ctx context.Context, req publicapi.CreateMyOrgServiceAccountCredentialRequestObject) (publicapi.CreateMyOrgServiceAccountCredentialResponseObject, error) {
	var out publicapi.OrgServiceAccountCredential
	st, e, err := s.changeOrgSA(ctx, req.Id, req.ServiceAccountId, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error {
		in := serviceaccount.CredentialInput{Type: string(req.Body.Type), ExpiresAt: req.Body.ExpiresAt}
		if req.Body.Alg != nil {
			in.Alg = string(*req.Body.Alg)
		}
		if req.Body.PublicKey != nil {
			var err error
			if in.PublicKey, err = json.Marshal(*req.Body.PublicKey); err != nil {
				return err
			}
		}
		x, secret, err := s.a.serviceAccounts.AddCredential(ctx, tx, sa, in, c.ac.Audit, c.ac.RequestID)
		if err != nil {
			return err
		}
		out = s.orgCredentialOut(x)
		out.Secret = optional(secret)
		return nil
	})
	switch st {
	case http.StatusOK:
		return publicapi.CreateMyOrgServiceAccountCredential201JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.CreateMyOrgServiceAccountCredential400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.CreateMyOrgServiceAccountCredential401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.CreateMyOrgServiceAccountCredential403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.CreateMyOrgServiceAccountCredential404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.CreateMyOrgServiceAccountCredential409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) RevokeMyOrgServiceAccountCredential(ctx context.Context, req publicapi.RevokeMyOrgServiceAccountCredentialRequestObject) (publicapi.RevokeMyOrgServiceAccountCredentialResponseObject, error) {
	var out publicapi.OrgServiceAccountCredential
	st, e, err := s.changeOrgSA(ctx, req.Id, req.ServiceAccountId, false, func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error {
		x, err := s.a.serviceAccounts.RevokeCredential(ctx, tx, sa, req.CredentialId, c.ac.Audit, c.ac.RequestID)
		out = s.orgCredentialOut(x)
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.RevokeMyOrgServiceAccountCredential200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.RevokeMyOrgServiceAccountCredential401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.RevokeMyOrgServiceAccountCredential403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.RevokeMyOrgServiceAccountCredential404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.RevokeMyOrgServiceAccountCredential409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) ListMyOrgServiceAccountSuspensions(ctx context.Context, req publicapi.ListMyOrgServiceAccountSuspensionsRequestObject) (publicapi.ListMyOrgServiceAccountSuspensionsResponseObject, error) {
	out := publicapi.OrgServiceAccountSuspensions{Suspensions: []publicapi.OrgServiceAccountSuspension{}}
	st, e, err := s.readOrgSA(ctx, req.Id, req.ServiceAccountId, func(ctx context.Context, tx port.Tx, _ authzCall, sa port.ServiceAccount) error {
		ss, err := tx.Suspensions().ListByTarget(ctx, sa.RealmID, port.SuspensionTargetServiceAccount, sa.ID)
		for _, sp := range ss {
			// 運営者による停止は見せない（理由を含め、Org の管理者の扱う範囲ではない）。
			if sp.Category == accountstate.CategoryCustomerRequest {
				out.Suspensions = append(out.Suspensions, orgServiceAccountSuspension(sp, s.a.deps.Clock.Now()))
			}
		}
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgServiceAccountSuspensions200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgServiceAccountSuspensions401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgServiceAccountSuspensions403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgServiceAccountSuspensions404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.ListMyOrgServiceAccountSuspensions409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) SuspendMyOrgServiceAccount(ctx context.Context, req publicapi.SuspendMyOrgServiceAccountRequestObject) (publicapi.SuspendMyOrgServiceAccountResponseObject, error) {
	var out publicapi.OrgServiceAccountSuspension
	st, e, err := s.changeOrgSA(ctx, req.Id, req.ServiceAccountId, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error {
		t := serviceaccount.Target(sa)
		t.OrgPublicID = c.sc.OrgPublicID
		in := account.Suspend{Category: accountstate.CategoryCustomerRequest, Reason: req.Body.Reason, StartsAt: req.Body.StartsAt, EndsAt: req.Body.EndsAt}
		sp, _, err := s.a.accounts.Suspend(ctx, tx, sa.RealmID, t, in, c.ac.Audit, c.ac.RequestID)
		out = orgServiceAccountSuspension(sp, s.a.deps.Clock.Now())
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.SuspendMyOrgServiceAccount201JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.SuspendMyOrgServiceAccount400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.SuspendMyOrgServiceAccount401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.SuspendMyOrgServiceAccount403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.SuspendMyOrgServiceAccount404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.SuspendMyOrgServiceAccount409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) LiftMyOrgServiceAccountSuspension(ctx context.Context, req publicapi.LiftMyOrgServiceAccountSuspensionRequestObject) (publicapi.LiftMyOrgServiceAccountSuspensionResponseObject, error) {
	var out publicapi.OrgServiceAccountSuspension
	st, e, err := s.changeOrgSA(ctx, req.Id, req.ServiceAccountId, req.Body == nil, func(ctx context.Context, tx port.Tx, c authzCall, sa port.ServiceAccount) error {
		sp, err := tx.Suspensions().GetByPublicID(ctx, sa.RealmID, req.SuspensionId)
		if err == nil && (sp.TargetType != port.SuspensionTargetServiceAccount || sp.TargetID != sa.ID || sp.Category != accountstate.CategoryCustomerRequest) {
			err = errs.New(errs.KindNotFound, "suspension")
		}
		if err != nil {
			return err
		}
		sp, err = s.a.accounts.LiftOrgSuspension(ctx, tx, sa.RealmID, c.sc.OrgPublicID, sp, req.Body.Reason, c.ac.Audit, c.ac.RequestID)
		out = orgServiceAccountSuspension(sp, s.a.deps.Clock.Now())
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.LiftMyOrgServiceAccountSuspension200JSONResponse(out), nil
	case http.StatusBadRequest:
		return publicapi.LiftMyOrgServiceAccountSuspension400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse(e)}, nil
	case http.StatusUnauthorized:
		return publicapi.LiftMyOrgServiceAccountSuspension401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.LiftMyOrgServiceAccountSuspension403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.LiftMyOrgServiceAccountSuspension404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.LiftMyOrgServiceAccountSuspension409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}

func (s publicServer) ListMyOrgServiceAccountResources(ctx context.Context, req publicapi.ListMyOrgServiceAccountResourcesRequestObject) (publicapi.ListMyOrgServiceAccountResourcesResponseObject, error) {
	out := publicapi.OrgServiceAccountResources{Resources: []publicapi.OrgServiceAccountResource{}}
	st, e, err := s.orgSA(ctx, req.Id, false, false, func(ctx context.Context, tx port.Tx, c authzCall) error {
		if s.a.resources == nil {
			return nil
		}
		xs, err := tx.OAuthResources().List(ctx, c.sc.RealmID)
		for _, x := range xs {
			if x.OrgServiceAccounts {
				out.Resources = append(out.Resources, publicapi.OrgServiceAccountResource{Uri: x.URI, Name: x.Name, Scopes: nonNilStrings(x.Scopes)})
			}
		}
		return err
	})
	switch st {
	case http.StatusOK:
		return publicapi.ListMyOrgServiceAccountResources200JSONResponse(out), nil
	case http.StatusUnauthorized:
		return publicapi.ListMyOrgServiceAccountResources401JSONResponse{UnauthenticatedJSONResponse: publicapi.UnauthenticatedJSONResponse(e)}, nil
	case http.StatusForbidden:
		return publicapi.ListMyOrgServiceAccountResources403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse(e)}, nil
	case http.StatusNotFound:
		return publicapi.ListMyOrgServiceAccountResources404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse(e)}, nil
	case http.StatusConflict:
		return publicapi.ListMyOrgServiceAccountResources409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse(e)}, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, errStatus(st)
}
