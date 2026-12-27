package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/ratelimit"
)

// サービスアカウントの client credentials を公開の /oauth2/token でも受ける（フィーチャー public_client_credentials。ADR 0146）。
//
//	POST /oauth2/token  grant_type=client_credentials で、client_id がサービスアカウント（sva_…）のもの（op.Server の前で受ける）
//
// 出すのは登録したリソースに向けたトークンだけ（resource は必須）。管理 API 向けのトークンは管理 API の /v1/admin/token だけで出す。

// serviceAccountIDPrefix はサービスアカウントの client_id の接頭辞。連携先（cli_…）とはいつも違う。
const serviceAccountIDPrefix = string(id.ServiceAccount) + "_"

// withServiceAccountToken は token エンドポイントの、サービスアカウントの client credentials を op.Server の前で受ける。
// 連携先の client credentials は今までどおり op.Server に渡す（unauthorized_client）。
func (s *oidcServer) withServiceAccountToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.ParseForm() == nil && r.PostForm.Get("grant_type") == serviceaccount.GrantClientCredentials &&
			strings.HasPrefix(requestedClientID(r), serviceAccountIDPrefix) {
			s.guardServiceAccountToken(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requestedClientID は要求の client_id を読む。Basic の利用者名、本文の client_id、client assertion の iss（署名は確かめない。
// 振り分けにだけ使う）の順。
func requestedClientID(r *http.Request) string {
	if u, _, ok := r.BasicAuth(); ok {
		v, err := url.QueryUnescape(u)
		if err != nil {
			return ""
		}
		return v
	}
	if v := r.PostForm.Get("client_id"); v != "" {
		return v
	}
	parts := strings.Split(r.PostForm.Get("client_assertion"), ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(b, &c) != nil {
		return ""
	}
	return c.Iss
}

// guardServiceAccountToken は接続元ごとのレートリミットを確かめ、応答の時間の差を下限の内側に隠す（ログインと同じ下限）。
// 存在しないサービスアカウントと秘密の誤りを、応答の中身と時間で区別させないため。
func (s *oidcServer) guardServiceAccountToken(w http.ResponseWriter, r *http.Request) {
	floor := s.a.cfg.Security.Login.MinResponseTime.D()
	start := time.Now()
	bw := &bufferedWriter{w: w}
	c, _ := r.Context().Value(clientKey{}).(client)
	err := s.a.perIP.Allow(r.Context(), "sa-token:ip:"+s.a.realm.ID+":"+ratelimit.Bucket(c.IP))
	ex, limited := errors.AsType[*ratelimit.ExceededError](err)
	switch {
	case limited:
		if ex.First {
			s.a.recordRateLimit(r.Context(), "ip", r.URL.Path)
		}
		writeRateLimited(bw, ex)
	case err != nil:
		s.writeOAuthError(bw, r, err)
	default:
		s.serviceAccountToken(bw, r)
	}
	if wait := floor - time.Since(start); wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
		}
	}
	bw.flush()
}

// serviceAccountToken はサービスアカウントの client credentials（RFC 6749 4.4、RFC 7523）で、リソースに向けたトークンを出す。
func (s *oidcServer) serviceAccountToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cc, err := clientCredentials(r)
	if err != nil {
		s.writeOAuthError(w, r, err)
		return
	}
	// DPoP の証明があれば鍵に結び付ける（ADR 0113）。htu は token エンドポイント。
	b, err := s.tokenBinding(ctx, r.Method, r.URL.Path, r.Header, port.Client{})
	if err != nil {
		s.writeOAuthError(w, r, err)
		return
	}
	tr := serviceaccount.TokenRequest{GrantType: serviceaccount.GrantClientCredentials, ClientID: cc.ClientID, ClientSecret: cc.ClientSecret,
		AssertionType: cc.ClientAssertionType, Assertion: cc.ClientAssertion, JKT: b.JKT, Resources: r.PostForm["resource"],
		Scope: r.PostForm.Get("scope"), RequireResource: true, Audiences: []string{s.endpoint(oidcToken)}}
	var is serviceaccount.Issued
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		is, err = s.a.serviceAccounts.Token(ctx, tx, s.a.realm.ID, tr, requestID(ctx))
		return err
	})
	if err != nil {
		s.writeOAuthError(w, r, serviceAccountTokenErr(err))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	writeJSON(w, http.StatusOK, &oidc.AccessTokenResponse{AccessToken: is.Token, TokenType: tokenType(b),
		ExpiresIn: uint64(is.ExpiresIn / time.Second), Scope: is.Scopes}) // #nosec G115 -- ExpiresIn は設定の正の寿命
}

// serviceAccountTokenErr は authn/serviceaccount のエラーを token エンドポイントのエラー（RFC 6749 5.2、RFC 8707）にする。
func serviceAccountTokenErr(err error) error {
	switch {
	case errors.Is(err, serviceaccount.ErrInvalidClient):
		return oidc.ErrInvalidClient()
	case errors.Is(err, serviceaccount.ErrInvalidTarget):
		return errInvalidTarget()
	case errors.Is(err, serviceaccount.ErrInvalidScope):
		return oidc.ErrInvalidScope()
	case errors.Is(err, serviceaccount.ErrUnsupportedGrant):
		return oidc.ErrUnsupportedGrantType()
	case errors.Is(err, errs.Invalid):
		return oidc.ErrInvalidRequest()
	}
	return err
}
