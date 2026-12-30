package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

// oidcOrgs は本人の入れる Org の一覧（ADR 0143）。
const oidcOrgs = "/oauth2/orgs"

// listedOrg は一覧の 1 件。
type listedOrg struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
}

// orgListing は、認証した連携先に、その連携先のアクセストークン（フォームの token）の本人が今入れる Org を返す。呼べるのは org_listing を
// 許した機密の連携先だけ。画面で Org を選ばせ、認可要求の org（ADR 0142）で認可をやり直すのに使う。
func (s *oidcServer) orgListing(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeOAuthError(w, r, oidc.ErrInvalidRequest().WithDescription("error parsing form"))
		return
	}
	cc, err := clientCredentials(r)
	if err != nil {
		s.writeOAuthError(w, r, err)
		return
	}
	ctx := r.Context()
	cl, err := s.authenticate(ctx, cc, []string{s.endpoint(oidcOrgs), s.a.issuer}, true)
	if err != nil {
		s.writeOAuthError(w, r, err)
		return
	}
	if !cl.OrgListing {
		s.writeOAuthError(w, r, oidc.ErrUnauthorizedClient().WithDescription("org_listing is not allowed for this client"))
		return
	}
	var orgs []port.Org
	err = s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		orgs, err = s.a.tokens.EnterableOrgs(ctx, tx, cl, r.PostForm.Get("token"))
		return err
	})
	if errors.Is(err, provider.ErrInvalidToken) {
		// 連携先は認証できているので 401 にしない（連携先の認証の誤りと区別する）。
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_token"})
		return
	}
	if err != nil {
		s.a.unavailable(w, r, err)
		return
	}
	out := make([]listedOrg, 0, len(orgs))
	for _, o := range orgs {
		out = append(out, listedOrg{ID: o.PublicID, Kind: string(o.Kind), Name: o.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"orgs": out})
}
