package app

import (
	"context"
	"slices"
	"time"

	"github.com/imohiyoko/iam/authn/pat"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 乗っ取られていた間に増えたものの見直し（フィーチャー takeover_response。ADR 0133 の 4）。since 以後に足された、今も使える
// 認証情報・メール・外部 ID・PAT・offline access を並べ、本人が選んだものをまとめて取り消す。誰が足したかは区別しない。

const reviewReverted = "reverted"

// reviewItems は本人の、since 以後（同じ時刻を含む）に足された、今も使えるものを足した順に返す。
func (s publicServer) reviewItems(ctx context.Context, tx port.Tx, userID string, since time.Time) ([]publicapi.SecurityReviewItem, error) {
	realmID := s.a.realm.ID
	var out []publicapi.SecurityReviewItem
	add := func(kind publicapi.SecurityReviewItemKind, id, label string, at time.Time) {
		if !at.Before(since) {
			out = append(out, publicapi.SecurityReviewItem{Kind: kind, Id: id, Label: label, CreatedAt: at})
		}
	}
	m, err := s.a.accounts.ListMethods(ctx, tx, realmID, userID)
	if err != nil {
		return nil, err
	}
	creds := slices.Concat(m.Passkeys, m.TOTP, m.Credentials)
	if m.Password != nil {
		creds = append(creds, *m.Password)
	}
	for _, c := range creds {
		add(publicapi.SecurityReviewItemKindCredential, c.PublicID, c.Method, c.CreatedAt)
	}
	for _, e := range m.Emails {
		if e.CreatedAt.Before(since) {
			continue
		}
		me, err := s.myEmail(ctx, tx, e)
		if err != nil {
			return nil, err
		}
		add(publicapi.SecurityReviewItemKindEmail, e.PublicID, me.Email, e.CreatedAt)
	}
	slugs, err := connectionSlugs(ctx, tx, realmID)
	if err != nil {
		return nil, err
	}
	for _, i := range m.Identities {
		add(publicapi.SecurityReviewItemKindIdentity, i.PublicID, slugs[i.ConnectionID], i.CreatedAt)
	}
	now := s.a.deps.Clock.Now()
	if s.a.pats != nil {
		ps, err := s.a.pats.List(ctx, tx, realmID, userID)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			if p.RevokedAt == nil && (p.ExpiresAt == nil || now.Before(*p.ExpiresAt)) {
				add(publicapi.SecurityReviewItemKindPersonalAccessToken, p.ID, p.Name, p.CreatedAt)
			}
		}
	}
	if s.a.tokens != nil && s.a.tokens.Offline {
		apps, err := s.a.tokens.OfflineApps(ctx, tx, realmID, userID)
		if err != nil {
			return nil, err
		}
		// CreatedAt は連携先の使える認可のうち最も古いもの。since より前から許していた連携先は出さない（取り消すと前からの認可も消える）。
		for _, a := range apps {
			add(publicapi.SecurityReviewItemKindOfflineAccess, a.Client.PublicID, a.Client.Name, a.CreatedAt)
		}
	}
	slices.SortStableFunc(out, func(a, b publicapi.SecurityReviewItem) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (s publicServer) GetMySecurityReview(ctx context.Context, req publicapi.GetMySecurityReviewRequestObject) (publicapi.GetMySecurityReviewResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.GetMySecurityReview401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.takeover == nil {
		return publicapi.GetMySecurityReview404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	var items []publicapi.SecurityReviewItem
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		items, err = s.reviewItems(ctx, tx, au.PrincipalID, req.Params.Since)
		return err
	})
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []publicapi.SecurityReviewItem{}
	}
	return publicapi.GetMySecurityReview200JSONResponse{Since: req.Params.Since, Items: items}, nil
}

func (s publicServer) RevertMySecurityReview(ctx context.Context, req publicapi.RevertMySecurityReviewRequestObject) (publicapi.RevertMySecurityReviewResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.RevertMySecurityReview401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.takeover == nil {
		return publicapi.RevertMySecurityReview404JSONResponse{NotFoundJSONResponse: notFound()}, nil
	}
	if req.Body == nil || len(req.Body.Items) > 100 || req.Body.Since.IsZero() {
		return publicapi.RevertMySecurityReview400JSONResponse{BadRequestJSONResponse: publicapi.BadRequestJSONResponse{Error: "invalid_request"}}, nil
	}
	since := req.Body.Since
	if !s.recent(ctx, au, role.ActionMeSessions) {
		return publicapi.RevertMySecurityReview401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
	}
	// since より後に始まった系列からは、since の時点で持っていた認証手段でのログインを求める（先にいた方を守る。2 と同じ）。
	err := s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		caller, err := tx.Sessions().Get(ctx, s.a.realm.ID, au.SessionID)
		if err != nil {
			return err
		}
		if !session.LineageStart(caller).After(since) {
			return nil
		}
		ok, err := takeover.CredentialsPredate(ctx, tx, caller, since)
		if err == nil && !ok {
			err = takeover.ErrOlderCredentialRequired
		}
		return err
	})
	if errCode(err) == takeover.CodeOlderCredentialRequired {
		return publicapi.RevertMySecurityReview403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: takeover.CodeOlderCredentialRequired}}, nil
	}
	if err != nil {
		return nil, err
	}
	out := publicapi.RevertMySecurityReview200JSONResponse{Results: make([]publicapi.SecurityReviewResult, 0, len(req.Body.Items))}
	for _, ref := range req.Body.Items {
		result, err := s.revertItem(ctx, au, since, ref)
		if err != nil {
			return nil, err
		}
		out.Results = append(out.Results, publicapi.SecurityReviewResult{Kind: string(ref.Kind), Id: ref.Id, Result: result})
	}
	return out, nil
}

// revertItem は 1 件を自分のトランザクションで取り消し、結果を返す。since 以後に足された今も使えるものでなければ not_found。
func (s publicServer) revertItem(ctx context.Context, au auth, since time.Time, ref publicapi.SecurityReviewRef) (string, error) {
	realmID := s.a.realm.ID
	var revoked []string
	nf, code, err := s.change(ctx, func(ctx context.Context, tx port.Tx, au auth) error {
		items, err := s.reviewItems(ctx, tx, au.PrincipalID, since)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(items, func(i publicapi.SecurityReviewItem) bool {
			return string(i.Kind) == string(ref.Kind) && i.Id == ref.Id
		}) {
			return errs.NotFound
		}
		switch ref.Kind {
		case publicapi.SecurityReviewRefKindCredential:
			c, err := s.a.accounts.RevokeCredential(ctx, tx, realmID, au.PrincipalID, ref.Id, au.Actor(), requestID(ctx))
			if err != nil || !s.knowledge(c.Method) {
				return err
			}
			// 知識の要素（パスワード）を外したら、今のセッション以外を失効させる（方式専用のパスと同じ）。
			revoked, err = s.a.sessions.RevokeAllTx(ctx, tx, realmID, au.PrincipalID, au.SessionID, session.ReasonCredentialChanged, au.Actor(), requestID(ctx))
			return err
		case publicapi.SecurityReviewRefKindEmail:
			return s.a.accounts.RemoveEmail(ctx, tx, realmID, au.PrincipalID, ref.Id, au.Actor(), requestID(ctx))
		case publicapi.SecurityReviewRefKindIdentity:
			_, err := s.a.accounts.UnlinkIdentity(ctx, tx, realmID, au.PrincipalID, ref.Id, au.Actor(), requestID(ctx))
			return err
		case publicapi.SecurityReviewRefKindPersonalAccessToken:
			u, err := tx.Users().Get(ctx, realmID, au.PrincipalID)
			if err != nil {
				return err
			}
			return s.a.pats.Revoke(ctx, tx, realmID, u, ref.Id, pat.ReasonUser, s.a.patRequest(ctx, au.Actor()))
		case publicapi.SecurityReviewRefKindOfflineAccess:
			return s.a.tokens.RevokeOffline(ctx, tx, realmID, au.PrincipalID, ref.Id, requestID(ctx))
		}
		return errs.NotFound
	})
	s.a.sessions.ForgetIDs(ctx, realmID, revoked)
	switch {
	case err != nil:
		return "", err
	case nf:
		return "not_found", nil
	case code != "":
		return code, nil
	}
	return reviewReverted, nil
}
