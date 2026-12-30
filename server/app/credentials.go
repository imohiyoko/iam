package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/pat"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 運営者による認証情報の無効化（design.md 4.6、ADR 0052）。

func (s adminServer) ListUserCredentials(ctx context.Context, req adminapi.ListUserCredentialsRequestObject) (adminapi.ListUserCredentialsResponseObject, error) {
	_, d, err := s.a.authorize(ctx, role.PermCredentialsRevoke)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.ListUserCredentials401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(d.Body)}, nil
	case d != nil:
		return adminapi.ListUserCredentials403JSONResponse(d.Body), nil
	}
	var out adminapi.UserCredentials
	err = s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		m, err := s.a.accounts.ListMethods(ctx, tx, s.a.realm.ID, u.ID)
		if err != nil {
			return err
		}
		out, err = s.credentialsOut(ctx, tx, m)
		return err
	})
	if errors.Is(err, errs.NotFound) {
		return adminapi.ListUserCredentials404JSONResponse(adminError("not_found", "")), nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.ListUserCredentials200JSONResponse(out), nil
}

// credentialsOut は有効な認証情報の一覧（個人情報は含めない）。
func (s adminServer) credentialsOut(ctx context.Context, tx port.Tx, m account.Methods) (adminapi.UserCredentials, error) {
	out := adminapi.UserCredentials{Passkeys: []adminapi.UserPasskey{}, Identities: []adminapi.UserIdentity{}, Totp: []adminapi.UserTOTP{},
		Credentials: []adminapi.UserCredential{}}
	slugs, err := connectionSlugs(ctx, tx, s.a.realm.ID)
	if err != nil {
		return out, err
	}
	for _, p := range m.Passkeys {
		up, err := s.a.userPasskey(ctx, tx, p)
		if err != nil {
			return out, err
		}
		out.Passkeys = append(out.Passkeys, up)
	}
	for _, i := range m.Identities {
		out.Identities = append(out.Identities, adminapi.UserIdentity{Id: i.PublicID, Connection: slugs[i.ConnectionID], CreatedAt: i.CreatedAt})
	}
	for _, t := range m.TOTP {
		out.Totp = append(out.Totp, adminapi.UserTOTP{Id: t.PublicID, CreatedAt: t.CreatedAt})
	}
	for _, c := range m.Credentials {
		out.Credentials = append(out.Credentials, adminapi.UserCredential{Id: c.PublicID, Method: c.Method, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt})
	}
	if m.Password != nil {
		out.Password = &adminapi.UserPassword{CreatedAt: m.Password.CreatedAt}
	}
	return out, nil
}

func (s adminServer) RevokeUserCredential(ctx context.Context, req adminapi.RevokeUserCredentialRequestObject) (adminapi.RevokeUserCredentialResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermCredentialsRevoke)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.RevokeUserCredential401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(d.Body)}, nil
	case d != nil:
		return adminapi.RevokeUserCredential403JSONResponse(d.Body), nil
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		if err := s.a.outranks(ctx, tx, p, u.ID); err != nil {
			return err
		}
		return s.a.accounts.AdminRevokeCredential(ctx, tx, s.a.realm.ID, u, req.CredentialId, p.Actor, requestID(ctx))
	})
	if errors.Is(err, errs.NotFound) {
		return adminapi.RevokeUserCredential404JSONResponse(adminError("not_found", "")), nil
	}
	if errors.Is(err, errOutranked) {
		return adminapi.RevokeUserCredential403JSONResponse(adminError(errs.CodePermissionDenied, "")), nil
	}
	if err != nil {
		return nil, err
	}
	return adminapi.RevokeUserCredential204Response{}, nil
}

// revokeUserSessions は呼び出し側のトランザクションでユーザーの全セッションを失効させる。確定の後に
// sessions.ForgetIDs で返した ID のキャッシュを消す。
func (s adminServer) revokeUserSessions(ctx context.Context, tx port.Tx, userID string, p adminPrincipal) ([]string, error) {
	return s.a.sessions.RevokeAllTx(ctx, tx, s.a.realm.ID, userID, "", session.ReasonAdmin, p.Actor, requestID(ctx))
}

func (s adminServer) RevokeUserPassword(ctx context.Context, req adminapi.RevokeUserPasswordRequestObject) (adminapi.RevokeUserPasswordResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermCredentialsRevoke)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.RevokeUserPassword401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(d.Body)}, nil
	case d != nil:
		return adminapi.RevokeUserPassword403JSONResponse(d.Body), nil
	}
	var revoked []string
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		if err := s.a.outranks(ctx, tx, p, u.ID); err != nil {
			return err
		}
		if err := s.a.accounts.AdminRevokePassword(ctx, tx, s.a.realm.ID, u, p.Actor, requestID(ctx)); err != nil {
			return err
		}
		// パスワードはセッションの認証情報に入れないので、全セッションを同じトランザクションで失効させる（ADR 0051）。
		revoked, err = s.revokeUserSessions(ctx, tx, u.ID, p)
		return err
	})
	if errors.Is(err, errs.NotFound) {
		return adminapi.RevokeUserPassword404JSONResponse(adminError("not_found", "")), nil
	}
	if errors.Is(err, errOutranked) {
		return adminapi.RevokeUserPassword403JSONResponse(adminError(errs.CodePermissionDenied, "")), nil
	}
	if err != nil {
		return nil, err
	}
	s.a.sessions.ForgetIDs(ctx, s.a.realm.ID, revoked)
	return adminapi.RevokeUserPassword204Response{}, nil
}

func (s adminServer) RevokeAllUserCredentials(ctx context.Context, req adminapi.RevokeAllUserCredentialsRequestObject) (adminapi.RevokeAllUserCredentialsResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermCredentialsRevoke)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.RevokeAllUserCredentials401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(d.Body)}, nil
	case d != nil:
		return adminapi.RevokeAllUserCredentials403JSONResponse(d.Body), nil
	}
	var r account.Revoked
	var revoked []string
	pats := -1
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		if err := s.a.outranks(ctx, tx, p, u.ID); err != nil {
			return err
		}
		if r, err = s.a.accounts.RevokeAllCredentials(ctx, tx, s.a.realm.ID, u, p.Actor, requestID(ctx)); err != nil {
			return err
		}
		// 本人の Personal Access Token も取り消す（ADR 0109。フィーチャーが動いているときだけ。止めれば片付けで消える）。
		if s.a.pats != nil {
			if pats, err = s.a.pats.RevokeAll(ctx, tx, s.a.realm.ID, u, pat.ReasonRevokeAll, s.a.patRequest(ctx, p.Actor)); err != nil {
				return err
			}
		}
		revoked, err = s.revokeUserSessions(ctx, tx, u.ID, p)
		return err
	})
	if errors.Is(err, errs.NotFound) {
		return adminapi.RevokeAllUserCredentials404JSONResponse(adminError("not_found", "")), nil
	}
	if errors.Is(err, errOutranked) {
		return adminapi.RevokeAllUserCredentials403JSONResponse(adminError(errs.CodePermissionDenied, "")), nil
	}
	if err != nil {
		return nil, err
	}
	s.a.sessions.ForgetIDs(ctx, s.a.realm.ID, revoked)
	out := adminapi.RevokeAllUserCredentials200JSONResponse{Passkeys: r.Passkeys, Identities: r.Identities, Totp: r.TOTP, Credentials: r.Credentials,
		Password: r.Password, RecoveryCodes: r.RecoveryCodes, Sessions: len(revoked)}
	if pats >= 0 {
		out.PersonalAccessTokens = &pats
	}
	return out, nil
}
