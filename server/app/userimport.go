package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/userimport"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
)

// 他の認証基盤の利用者の取り込み（フィーチャー user_import。ADR 0154）。

const codeUserImportDisabled = "user_import_disabled"

// ErrUserImportDisabled は、フィーチャー user_import（か、この realm のパスワードの方式）が動いていないこと。
var ErrUserImportDisabled = errs.WithCode(errs.KindNotFound, codeUserImportDisabled, "feature user_import (or the password method in this realm) is not active")

// ImportUsers は利用者を取り込む（`iam users import`）。
func (a *App) ImportUsers(ctx context.Context, entries []userimport.Entry) ([]userimport.Result, error) {
	if a.userImport == nil {
		return nil, ErrUserImportDisabled
	}
	return a.userImport.Import(ctx, a.realm.ID, entries, audit.Actor{Type: "operator_cli"}, "")
}

func (s adminServer) ImportUsers(ctx context.Context, req adminapi.ImportUsersRequestObject) (adminapi.ImportUsersResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermUsersImport)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.ImportUsers401JSONResponse(d.Body), nil
	case d != nil:
		return adminapi.ImportUsers403JSONResponse(d.Body), nil
	case s.a.userImport == nil:
		return adminapi.ImportUsers404JSONResponse(adminError(codeUserImportDisabled, "")), nil
	}
	bad := func(code string) adminapi.ImportUsersResponseObject {
		return adminapi.ImportUsers400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(adminError(code, ""))}
	}
	if req.Body == nil || len(req.Body.Users) == 0 || len(req.Body.Users) > userimport.MaxBatch {
		return bad("invalid_request"), nil
	}
	entries := make([]userimport.Entry, len(req.Body.Users))
	for i, u := range req.Body.Users {
		entries[i] = userimport.Entry{ExternalID: deref(u.ExternalId), Email: u.Email, EmailVerified: u.EmailVerified,
			Disabled: u.Disabled != nil && *u.Disabled, PasswordHash: deref(u.PasswordHash)}
	}
	rs, err := s.a.userImport.Import(ctx, s.a.realm.ID, entries, p.Actor, requestID(ctx))
	if errors.Is(err, account.ErrViaNotAllowed) {
		return bad(errCode(err)), nil
	}
	if err != nil {
		return nil, err
	}
	out := adminapi.ImportUsers200JSONResponse{Results: make([]adminapi.ImportUserResult, len(rs))}
	for i, r := range rs {
		out.Results[i] = adminapi.ImportUserResult{ExternalId: optString(r.ExternalID), UserId: optString(r.UserID), Error: optString(r.Error)}
	}
	return out, nil
}
