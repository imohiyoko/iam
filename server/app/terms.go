package app

import (
	"context"
	"net/http"

	"github.com/imohiyoko/iam/account/terms"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 規約の版と本人の同意の記録（フィーチャー terms。ADR 0158）。

func (s publicServer) GetMyTerms(ctx context.Context, _ publicapi.GetMyTermsRequestObject) (publicapi.GetMyTermsResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.GetMyTerms401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.terms == nil {
		return publicapi.GetMyTerms404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	var st terms.Status
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) (err error) {
		st, err = s.a.terms.StatusOf(ctx, tx, s.a.realm.ID, au.PrincipalID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return publicapi.GetMyTerms200JSONResponse(termsStatusOut(st)), nil
}

func (s publicServer) AcceptMyTerms(ctx context.Context, req publicapi.AcceptMyTermsRequestObject) (publicapi.AcceptMyTermsResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.AcceptMyTerms401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.terms == nil {
		return publicapi.AcceptMyTerms404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	var out terms.Accepted
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) (err error) {
		out, err = s.a.terms.Accept(ctx, tx, s.a.realm.ID, au.PrincipalID, req.Id, au.Actor(), requestID(ctx))
		return err
	})
	switch errs.KindOf(err) {
	case errs.KindNotFound:
		return publicapi.AcceptMyTerms404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	case errs.KindConflict:
		return publicapi.AcceptMyTerms409JSONResponse{ConflictJSONResponse: publicapi.ConflictJSONResponse{Error: errCode(err)}}, nil
	}
	if err != nil {
		return nil, err
	}
	return publicapi.AcceptMyTerms200JSONResponse(termsAcceptanceOut(out)), nil
}

// termsStatusOut は同意の状態を API の形にする。管理 API は型の変換で使う。
func termsStatusOut(st terms.Status) publicapi.TermsStatus {
	out := publicapi.TermsStatus{Documents: make([]publicapi.TermsDocument, 0, len(st.Current)),
		Acceptances: make([]publicapi.TermsAcceptance, 0, len(st.History))}
	for _, c := range st.Current {
		d := publicapi.TermsDocument{Id: c.PublicID, Document: c.Document, Version: c.Version, Title: c.Title, Url: c.URL, Sha256: strPtr(c.SHA256),
			EffectiveAt: c.EffectiveAt}
		if !c.AcceptedAt.IsZero() {
			d.AcceptedAt = &c.AcceptedAt
		}
		out.Documents = append(out.Documents, d)
	}
	for _, a := range st.History {
		out.Acceptances = append(out.Acceptances, termsAcceptanceOut(a))
	}
	return out
}

func termsAcceptanceOut(a terms.Accepted) publicapi.TermsAcceptance {
	return publicapi.TermsAcceptance{Id: a.PublicID, Document: a.Document, Version: a.Version, Title: a.Title, Url: a.URL, Sha256: strPtr(a.SHA256),
		AcceptedAt: a.AcceptedAt}
}

// ---------------------------------------------------------------------------
// 管理 API

func termsVersionOut(v port.TermsVersion, current bool) adminapi.TermsVersion {
	return adminapi.TermsVersion{Id: v.PublicID, Document: v.Document, Version: v.Version, Title: v.Title, Url: v.URL, Sha256: strPtr(v.SHA256),
		EffectiveAt: v.EffectiveAt, Current: current, CreatedBy: v.CreatedBy, CreatedAt: v.CreatedAt, RetiredAt: v.RetiredAt}
}

// termsOp は権限 perm を確かめ、フィーチャーが動いていれば fn を1つのトランザクションで実行する。成功なら status は 200。
func (s adminServer) termsOp(ctx context.Context, perm string, fn func(ctx context.Context, tx port.Tx, p adminPrincipal) error) (outcome, error) {
	p, d, err := s.a.authorize(ctx, perm)
	if o, ok, err := outcomeOf(d, err); !ok {
		return o, err
	}
	if s.a.terms == nil {
		return failed(http.StatusNotFound, "terms_disabled"), nil
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error { return fn(ctx, tx, p) })
	if o, ok, err := outcomeOf(nil, err); !ok {
		return o, err
	}
	return outcome{status: http.StatusOK}, nil
}

// termsVersions は版の一覧と、版ごとの今の版かを返す。
func (s adminServer) termsVersions(ctx context.Context, tx port.Tx) ([]adminapi.TermsVersion, error) {
	vs, err := tx.Terms().ListVersions(ctx, s.a.realm.ID)
	if err != nil {
		return nil, err
	}
	current := map[string]bool{}
	for _, v := range terms.Current(vs, s.a.deps.Clock.Now()) {
		current[v.ID] = true
	}
	out := make([]adminapi.TermsVersion, 0, len(vs))
	for _, v := range vs {
		out = append(out, termsVersionOut(v, current[v.ID]))
	}
	return out, nil
}

// termsVersion は公開 ID が publicID の版を返す（今の版かは一覧から決まる）。
func (s adminServer) termsVersion(ctx context.Context, tx port.Tx, publicID string) (adminapi.TermsVersion, error) {
	vs, err := s.termsVersions(ctx, tx)
	if err != nil {
		return adminapi.TermsVersion{}, err
	}
	for _, v := range vs {
		if v.Id == publicID {
			return v, nil
		}
	}
	return adminapi.TermsVersion{}, errs.New(errs.KindNotFound, "terms version")
}

func (s adminServer) ListTermsVersions(ctx context.Context, _ adminapi.ListTermsVersionsRequestObject) (adminapi.ListTermsVersionsResponseObject, error) {
	var out []adminapi.TermsVersion
	o, err := s.termsOp(ctx, role.PermTermsManage, func(ctx context.Context, tx port.Tx, _ adminPrincipal) (err error) {
		out, err = s.termsVersions(ctx, tx)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.ListTermsVersions200JSONResponse{Versions: out}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.ListTermsVersions401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.ListTermsVersions403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.ListTermsVersions404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) CreateTermsVersion(ctx context.Context, req adminapi.CreateTermsVersionRequestObject) (adminapi.CreateTermsVersionResponseObject, error) {
	var out adminapi.TermsVersion
	o, err := s.termsOp(ctx, role.PermTermsManage, func(ctx context.Context, tx port.Tx, p adminPrincipal) error {
		if req.Body == nil {
			return terms.ErrInvalid
		}
		b := req.Body
		v, err := s.a.terms.Create(ctx, tx, s.a.realm.ID, terms.Input{Document: b.Document, Version: b.Version, Title: b.Title, URL: b.Url,
			SHA256: deref(b.Sha256), EffectiveAt: deref(b.EffectiveAt)}, p.Actor, requestID(ctx))
		if err != nil {
			return err
		}
		out, err = s.termsVersion(ctx, tx, v.PublicID)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.CreateTermsVersion201JSONResponse(out), nil
	case o.status == http.StatusBadRequest:
		return adminapi.CreateTermsVersion400JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusUnauthorized:
		return adminapi.CreateTermsVersion401JSONResponse(o.body), nil
	case o.status == http.StatusForbidden:
		return adminapi.CreateTermsVersion403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.CreateTermsVersion404JSONResponse(o.body), nil
	case o.status == http.StatusConflict:
		return adminapi.CreateTermsVersion409JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) RetireTermsVersion(ctx context.Context, req adminapi.RetireTermsVersionRequestObject) (adminapi.RetireTermsVersionResponseObject, error) {
	var out adminapi.TermsVersion
	o, err := s.termsOp(ctx, role.PermTermsManage, func(ctx context.Context, tx port.Tx, p adminPrincipal) error {
		v, err := s.a.terms.Retire(ctx, tx, s.a.realm.ID, req.Id, p.Actor, requestID(ctx))
		out = termsVersionOut(v, false)
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.RetireTermsVersion200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.RetireTermsVersion401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.RetireTermsVersion403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.RetireTermsVersion404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}

func (s adminServer) GetUserTerms(ctx context.Context, req adminapi.GetUserTermsRequestObject) (adminapi.GetUserTermsResponseObject, error) {
	var out adminapi.TermsStatus
	o, err := s.termsOp(ctx, role.PermUsersRead, func(ctx context.Context, tx port.Tx, _ adminPrincipal) error {
		u, err := tx.Users().GetByPublicID(ctx, s.a.realm.ID, req.Id)
		if err != nil {
			return err
		}
		st, err := s.a.terms.StatusOf(ctx, tx, s.a.realm.ID, u.ID)
		v := termsStatusOut(st)
		out = adminapi.TermsStatus{Documents: make([]adminapi.TermsDocument, 0, len(v.Documents)), Acceptances: make([]adminapi.TermsAcceptance, 0, len(v.Acceptances))}
		for _, d := range v.Documents {
			out.Documents = append(out.Documents, adminapi.TermsDocument(d))
		}
		for _, a := range v.Acceptances {
			out.Acceptances = append(out.Acceptances, adminapi.TermsAcceptance(a))
		}
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case o.status == http.StatusOK:
		return adminapi.GetUserTerms200JSONResponse(out), nil
	case o.status == http.StatusUnauthorized:
		return adminapi.GetUserTerms401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(o.body)}, nil
	case o.status == http.StatusForbidden:
		return adminapi.GetUserTerms403JSONResponse(o.body), nil
	case o.status == http.StatusNotFound:
		return adminapi.GetUserTerms404JSONResponse(o.body), nil
	}
	return nil, errUnexpected(o)
}
