package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/imohiyoko/iam/authn/appaccess"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）。OIDC・SAML・WS-Federation のどのログインも、連携先に渡す前にここで確かめる。
// 発行済みの OIDC のトークンは authn/provider が確かめる。

func clientApp(c port.Client) appaccess.App {
	return appaccess.App{Ref: port.AppRef{Kind: port.AppClient, ID: c.ID}, PublicID: c.PublicID, Name: c.Name}
}

func samlApp(sp port.SAMLServiceProvider) appaccess.App {
	return appaccess.App{Ref: port.AppRef{Kind: port.AppSAMLSP, ID: sp.ID}, PublicID: sp.ID, Name: sp.Name}
}

func wsfedApp(rp port.WSFedRelyingParty) appaccess.App {
	return appaccess.App{Ref: port.AppRef{Kind: port.AppWSFedRP, ID: rp.ID}, PublicID: rp.ID, Name: rp.Name}
}

// appDenied は、本人 au が orgID（内部 ID）に向けて連携先を使えないかを返し、使えなければ監査ログに残す。
func (a *App) appDenied(ctx context.Context, app appaccess.App, au auth, orgID string) (bool, error) {
	denied := false
	err := a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := a.tokens.Apps.Check(ctx, tx, a.realm.ID, app.Ref, au.PrincipalID, orgID, a.deps.Clock.Now())
		if denied = errors.Is(err, appaccess.ErrDenied); !denied {
			return err
		}
		var orgPublicID string
		if orgID != "" {
			o, err := tx.Orgs().Get(ctx, a.realm.ID, orgID)
			if err != nil {
				return err
			}
			orgPublicID = o.PublicID
		}
		c := a.clientOf(ctx)
		return a.appAccess.Denied(ctx, tx, app, audit.Event{RealmID: a.realm.ID, OrgID: orgPublicID, Actor: au.Actor(), SessionID: au.SessionID,
			SID: au.SID, IP: c.IP, UserAgent: c.UserAgent, RequestID: requestID(ctx)})
	})
	return denied, err
}

// clientDenied は OIDC の連携先 clientID（公開の client_id）の appDenied。
func (a *App) clientDenied(ctx context.Context, clientID string, au auth, orgID string) (bool, error) {
	var cl port.Client
	err := a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		cl, err = tx.Clients().GetByPublicID(ctx, a.realm.ID, clientID)
		return err
	})
	if err != nil {
		return false, err
	}
	return a.appDenied(ctx, clientApp(cl), au, orgID)
}

// 管理 API（/v1/admin/app-access。権限 clients:manage）。

// appAccessOp は clients:manage を確かめ、連携先を引いて fn を1つのトランザクションで実行する。成功なら status は 200。
func (s adminServer) appAccessOp(ctx context.Context, kind adminapi.AppKind, id string, write bool,
	fn func(ctx context.Context, tx port.Tx, app appaccess.App, p adminPrincipal) error) (outcome, error) {
	p, d, err := s.a.authorize(ctx, role.PermClientsManage)
	if o, ok, err := outcomeOf(d, err); !ok {
		return o, err
	}
	switch port.AppKind(kind) {
	case port.AppClient:
	case port.AppSAMLSP:
		if s.a.samlIdP == nil {
			return failed(http.StatusNotFound, "saml_idp_disabled"), nil
		}
	case port.AppWSFedRP:
		if s.a.wsfed == nil {
			return failed(http.StatusNotFound, "wsfed_disabled"), nil
		}
	default:
		return failed(http.StatusNotFound, "not_found"), nil
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		var app appaccess.App
		switch port.AppKind(kind) {
		case port.AppSAMLSP:
			sp, err := tx.SAMLIdP().GetServiceProvider(ctx, s.a.realm.ID, id)
			if err != nil {
				return err
			}
			app = samlApp(sp)
		case port.AppWSFedRP:
			rp, err := tx.WSFed().GetRelyingParty(ctx, s.a.realm.ID, id)
			if err != nil {
				return err
			}
			app = wsfedApp(rp)
		default:
			c, err := tx.Clients().GetByPublicID(ctx, s.a.realm.ID, id)
			if err != nil {
				return err
			}
			// 運営者の画面を絞って、運営者が自分を締め出さないように。
			if write && reservedClient(c) {
				return errReservedClient
			}
			app = clientApp(c)
		}
		return fn(ctx, tx, app, p)
	})
	if e, ok := errors.AsType[*errs.Error](err); ok && errors.Is(err, appaccess.ErrInvalid) {
		return outcome{status: http.StatusBadRequest, body: adminError(errCode(err), e.Msg)}, nil
	}
	if o, ok, err := outcomeOf(nil, err); !ok {
		return o, err
	}
	return outcome{status: http.StatusOK}, nil
}

func appAccessOut(v appaccess.View) adminapi.AppAccess {
	return adminapi.AppAccess{Restricted: v.Restricted, Orgs: append([]string{}, v.Orgs...), Groups: append([]string{}, v.Groups...),
		Users: append([]string{}, v.Users...), UpdatedAt: v.UpdatedAt}
}

func (s adminServer) GetAppAccess(ctx context.Context, req adminapi.GetAppAccessRequestObject) (adminapi.GetAppAccessResponseObject, error) {
	var out appaccess.View
	o, err := s.appAccessOp(ctx, req.Kind, req.Id, false, func(ctx context.Context, tx port.Tx, app appaccess.App, _ adminPrincipal) error {
		var err error
		out, err = s.a.appAccess.Get(ctx, tx, s.a.realm.ID, app)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GetAppAccess200JSONResponse(appAccessOut(out)), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GetAppAccess401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.GetAppAccess403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GetAppAccess404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) PutAppAccess(ctx context.Context, req adminapi.PutAppAccessRequestObject) (adminapi.PutAppAccessResponseObject, error) {
	var out appaccess.View
	o, err := s.appAccessOp(ctx, req.Kind, req.Id, true, func(ctx context.Context, tx port.Tx, app appaccess.App, p adminPrincipal) error {
		// 省いた項目を空とみなすと、書き間違いで連携先をだれも使えなくする。3 つとも書かせる。
		if req.Body == nil || req.Body.Orgs == nil || req.Body.Groups == nil || req.Body.Users == nil {
			return errs.WithCode(errs.KindInvalid, "invalid_app_access", "orgs, groups and users are required")
		}
		var err error
		out, err = s.a.appAccess.Put(ctx, tx, s.a.realm.ID, app, appaccess.Subjects{Orgs: req.Body.Orgs, Groups: req.Body.Groups, Users: req.Body.Users},
			p.Actor, requestID(ctx))
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.PutAppAccess200JSONResponse(appAccessOut(out)), nil
	case o.status == http.StatusBadRequest:
		return adminapi.PutAppAccess400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.PutAppAccess401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.PutAppAccess403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.PutAppAccess404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) DeleteAppAccess(ctx context.Context, req adminapi.DeleteAppAccessRequestObject) (adminapi.DeleteAppAccessResponseObject, error) {
	o, err := s.appAccessOp(ctx, req.Kind, req.Id, true, func(ctx context.Context, tx port.Tx, app appaccess.App, p adminPrincipal) error {
		return s.a.appAccess.Remove(ctx, tx, s.a.realm.ID, app, p.Actor, requestID(ctx))
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.DeleteAppAccess204Response{}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.DeleteAppAccess401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.DeleteAppAccess403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.DeleteAppAccess404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}
