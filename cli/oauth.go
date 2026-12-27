package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// サービスの API 向けのアクセストークン。どちらの道も認可コードフロー（PKCE S256）で、連携先ごとの絞り込み（ADR 0149）・
// Org・acr などの確かめは、ブラウザからの認可要求と同じところで効く。
//   - 端末でログインしたとき：CLI のセッションを Bearer で付けて認可要求を送り、転送の Location からコードを読む
//   - ブラウザでログインするとき：127.0.0.1 の待ち受けでコードを受け取る（RFC 8252）

// callbackPath は戻り先のパス。連携先には http://127.0.0.1/callback を登録する（ポートは問われない。RFC 8252 7.3）。
const callbackPath = "/callback"

var errLoginRequired = errors.New("ログインしていないか、期限が切れています。iam-cli login でログインしてください")

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	IDToken      string `json:"id_token"`
}

type authRequest struct{ redirect, state, verifier string }

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read は失敗しない（Go 1.24 以降）
	return base64.RawURLEncoding.EncodeToString(b)
}

func newAuthRequest(redirect string) authRequest {
	return authRequest{redirect: redirect, state: random(), verifier: random()}
}

func (r authRequest) url(p Profile, prompt string) string {
	sum := sha256.Sum256([]byte(r.verifier))
	scopes := []string{"openid", "email"}
	for _, s := range p.Scopes {
		if !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	q := url.Values{"client_id": {p.ClientID}, "response_type": {"code"}, "redirect_uri": {r.redirect}, "scope": {strings.Join(scopes, " ")},
		"state": {r.state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"}}
	if p.Resource != "" {
		q.Set("resource", p.Resource)
	}
	if p.Org != "" {
		q.Set("org", p.Org)
	}
	if prompt != "" {
		q.Set("prompt", prompt)
	}
	return p.URL + "/oauth2/authorize?" + q.Encode()
}

// code は戻り先に届いた値からコードを取り出す。
func (r authRequest) code(q url.Values) (string, error) {
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(r.state)) != 1 {
		return "", errState
	}
	switch e := q.Get("error"); e {
	case "":
	case "login_required":
		return "", errLoginRequired
	case "access_denied":
		return "", errors.New("このアプリを使うことを許されていません（会社（Org）か、アプリを使える人の設定）。管理者に確かめてください")
	default:
		return "", fmt.Errorf("iam が認可を拒みました（%s %s）", printable(e), printable(q.Get("error_description")))
	}
	if c := q.Get("code"); c != "" {
		return c, nil
	}
	return "", errors.New("iam の応答に認可コードがありません")
}

var errState = errors.New("認可の応答の state が合いません")

// authorizeWithSession は CLI のセッションで認可コードを受け取り、トークンに替える。
func (c *client) authorizeWithSession(ctx context.Context, p Profile, session string) (tokenResponse, error) {
	r := newAuthRequest("http://127.0.0.1" + callbackPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.url(p, "none"), nil)
	if err != nil {
		return tokenResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+session)
	resp, err := c.send(req, nil)
	if resp == nil {
		return tokenResponse{}, err
	}
	loc, lerr := resp.Location()
	if lerr != nil || loc.Scheme != "http" || loc.Host != "127.0.0.1" || loc.Path != callbackPath {
		// 連携先の登録の誤り（知らない client_id・戻り先）は、戻り先に転送されずに返る。
		return tokenResponse{}, fmt.Errorf("認可要求を受け付けられませんでした。-client-id と、連携先の戻り先 http://127.0.0.1%s の登録を確かめてください（HTTP %d）",
			callbackPath, resp.StatusCode)
	}
	code, err := r.code(loc.Query())
	if err != nil {
		return tokenResponse{}, err
	}
	return c.exchange(ctx, p, r, code)
}

func (c *client) exchange(ctx context.Context, p Profile, r authRequest, code string) (tokenResponse, error) {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {r.redirect}, "code_verifier": {r.verifier}, "client_id": {p.ClientID}}
	return c.token(ctx, p, form)
}

func (c *client) refresh(ctx context.Context, p Profile, token string) (tokenResponse, error) {
	return c.token(ctx, p, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {token}, "client_id": {p.ClientID}})
}

func (c *client) token(ctx context.Context, p Profile, form url.Values) (tokenResponse, error) {
	if p.Resource != "" {
		form.Set("resource", p.Resource)
	}
	var t tokenResponse
	if err := c.form(ctx, "/oauth2/token", form, &t); err != nil {
		return t, err
	}
	if t.AccessToken == "" || !strings.EqualFold(t.TokenType, "Bearer") {
		return t, fmt.Errorf("iam が Bearer のアクセストークンを返しませんでした（token_type %q）", t.TokenType)
	}
	return t, nil
}

func (c *client) revoke(ctx context.Context, p Profile, refresh string) error {
	return c.form(ctx, "/oauth2/revoke", url.Values{"token": {refresh}, "token_type_hint": {"refresh_token"}, "client_id": {p.ClientID}}, nil)
}

// browserTimeout はブラウザでのログインを待つ時間。
const browserTimeout = 5 * time.Minute

// authorizeInBrowser はブラウザでログインしてもらい、127.0.0.1 の待ち受けでコードを受け取ってトークンに替える。
func (a *App) authorizeInBrowser(ctx context.Context, c *client, p Profile) (tokenResponse, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return tokenResponse{}, err
	}
	r := newAuthRequest("http://" + ln.Addr().String() + callbackPath)
	type result struct {
		code string
		err  error
	}
	got := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != callbackPath {
			http.NotFound(w, req)
			return
		}
		code, err := r.code(req.URL.Query())
		if errors.Is(err, errState) {
			// 手元のほかのページやプロセスからの要求。待ち続ける。
			http.Error(w, "invalid state", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		msg := "端末に戻ってください。この画面は閉じてかまいません。"
		if err != nil {
			msg = "ログインできませんでした。端末の表示を確かめてください。"
		}
		_, _ = io.WriteString(w, "<!doctype html><meta charset=utf-8><title>iam-cli</title><p>"+msg)
		select {
		case got <- result{code, err}:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		// 応答を書き終えるまで少し待ってから閉じる。
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	u := r.url(p, "")
	a.info("ブラウザでログインしてください。開かなければ、この端末のブラウザで次の URL を開いてください:\n%s\n", u)
	if a.OpenBrowser != nil {
		_ = a.OpenBrowser(u)
	}
	wait, cancel := context.WithTimeout(ctx, browserTimeout)
	defer cancel()
	select {
	case res := <-got:
		if res.err != nil {
			return tokenResponse{}, res.err
		}
		return c.exchange(ctx, p, r, res.code)
	case <-wait.Done():
		if ctx.Err() != nil {
			return tokenResponse{}, errCanceled
		}
		return tokenResponse{}, errors.New("ブラウザでのログインを待つ時間が過ぎました")
	}
}

// idEmail は ID トークンのメール（表示だけに使う。トークンエンドポイントから TLS で直接受け取ったもの）。
func idEmail(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(b, &claims)
	return claims.Email
}
