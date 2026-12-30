package app

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	pathpkg "path"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/imohiyoko-go/bff"

	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/server/console"
	"github.com/imohiyoko/iam/server/metrics"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 運営者の画面（フィーチャー admin_console。ADR 0144、0145）。
//
// 管理のリスナーで動く機密の OIDC クライアント（BFF）。iam の公開の issuer に標準の認可コードフロー + PKCE でログインし、
// 管理 API に向けたトークン（RFC 8707）を DPoP（RFC 9449）に結び付けて受ける。トークンはサーバーの側（画面のセッション）
// だけに置き、ブラウザには推測できないセッションの Cookie だけを渡す。/console/api/… は、そのトークンを付けて管理 API に通す。
// ログイン・更新・失効・Back-Channel Logout は imohiyoko-go の bff に任せる（iam 以外の OP でも動く標準の部品）。

// errReservedClient は組み込みのクライアントとリソースを管理 API で変えようとしたこと（ADR 0145）。
var errReservedClient = errs.WithCode(errs.KindPermissionDenied, "reserved", "reserved for the admin console")

// adminConsole は運営者の画面の BFF。
type adminConsole struct {
	a        *App
	sessions *bff.Manager
	// api は管理 API の経路（認証の前から）。画面の要求はプロセスの中で通す。
	api http.Handler
	// apiBase は管理 API の外から見た URL（oidc.dpop.admin_url）。DPoP の証明の htu に使う。
	apiBase string
	// files は画面のファイル（web/console をビルドしたもの）。
	files consoleFiles
}

// newAdminConsole はフィーチャー admin_console が動いていれば、組み込みのクライアントとリソースをそろえ、BFF を作る。
func newAdminConsole(ctx context.Context, cfg config.Config, d Deps, plan feature.Plan, a *App) (*adminConsole, error) {
	if !plan.IsActive(feature.AdminConsole) {
		return nil, nil
	}
	base := cfg.Server.AdminConsoleURL
	if base == "" {
		d.Logger.Warn("the admin_console feature is active but the admin console is disabled: set server.admin_console_url")
		return nil, nil
	}
	switch {
	case a.issuer == "":
		return nil, errors.New("app: the admin_console feature requires server.public_url")
	case a.dpop == nil || cfg.OIDC.DPoP.AdminURL == "":
		return nil, errors.New("app: the admin_console feature requires the dpop feature and oidc.dpop.admin_url")
	case !plan.IsActive(feature.ResourceIndicators):
		return nil, errors.New("app: the admin_console feature requires the resource_indicators feature")
	}
	env := cfg.Server.AdminConsoleSecretEnv
	secret := os.Getenv(env)
	_ = os.Unsetenv(env)
	if len(secret) < 32 {
		return nil, fmt.Errorf("app: server.admin_console_secret_env: %s must hold a secret of at least 32 bytes", env)
	}
	if err := d.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		return ensureConsoleClient(ctx, tx, a.realm.ID, base, secret, d.Clock.Now())
	}); err != nil {
		return nil, fmt.Errorf("app: set up the admin console client: %w", err)
	}
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "iam admin console session", 32)
	if err != nil {
		return nil, err
	}
	client := &bff.Client{Issuer: a.issuer, ClientID: console.ClientID, ClientSecret: secret, RedirectURL: console.RedirectURI(base),
		Scopes: []string{"email"}, Resource: console.Resource(base), DPoP: true, HTTP: d.ConsoleHTTP, Now: d.Clock.Now}
	var store bff.Store = bff.NewMemoryStore()
	if d.Ephemeral.Shared() {
		store = &consoleStore{e: d.Ephemeral}
	}
	maxAge := int64(cfg.Security.Session.MaxAuthAge.Default.D() / time.Second)
	m, err := bff.New(bff.Config{Client: client, Store: store, Key: key, Name: "iam_console", SameSite: http.SameSiteStrictMode,
		// 管理 API は直近の認証（max_auth_age）を求めるので、ログインのたびに max_age で求める（OIDC Core 3.1.2.1）。
		// 管理の操作に passkey が要るのに passkey 以外でログインしていた（401 passkey_required。ADR 0152）ときは、画面が
		// passkey=1 を付けて送ってくる。今のログインを使い回さず（prompt=login）、ログイン画面で passkey を選べるようにする。
		AuthOptions: func(r *http.Request) bff.AuthOptions {
			o := bff.AuthOptions{MaxAge: max(maxAge, 1)}
			if r.URL.Query().Get("passkey") == "1" {
				o.Prompt = "login"
			}
			return o
		}})
	if err != nil {
		return nil, err
	}
	return &adminConsole{a: a, sessions: m, api: newAdminHandler(a), apiBase: strings.TrimSuffix(cfg.OIDC.DPoP.AdminURL, "/"),
		files: newConsoleFiles()}, nil
}

// ensureConsoleClient は組み込みのクライアントとリソースを、設定のとおりに作るか直す。
func ensureConsoleClient(ctx context.Context, tx port.Tx, realmID, base, secret string, now time.Time) error {
	hash := sha256.Sum256([]byte(secret))
	cl, err := tx.Clients().GetByPublicID(ctx, realmID, console.ClientID)
	fresh := errors.Is(err, errs.NotFound)
	if err != nil && !fresh {
		return err
	}
	if fresh {
		cl = port.Client{ID: id.New(id.Client), PublicID: console.ClientID, RealmID: realmID, CreatedAt: now}
	}
	cl.Name, cl.TrustLevel, cl.AuthMethod, cl.SecretHash, cl.JWKS = "運営者の画面", port.TrustFirstParty, port.ClientAuthSecret, hash[:], nil
	cl.RedirectURIs, cl.PostLogoutRedirectURIs = []string{console.RedirectURI(base)}, nil
	cl.IDTokenAlg, cl.BackchannelLogoutURI, cl.DPoPBoundAccessTokens = port.AlgES256, console.BackchannelLogoutURI(base), true
	cl.UpdatedAt = now
	if fresh {
		err = tx.Clients().Create(ctx, cl)
	} else {
		err = tx.Clients().Update(ctx, cl)
	}
	if err != nil {
		return err
	}
	uri := console.Resource(base)
	x, err := tx.OAuthResources().GetByURI(ctx, realmID, uri)
	if errors.Is(err, errs.NotFound) {
		return tx.OAuthResources().Create(ctx, port.OAuthResource{ID: id.NewExternal(id.OAuthResource), RealmID: realmID, URI: uri,
			Name: console.ResourceName, Scopes: []string{}, Clients: []string{console.ClientID}, ServiceAccounts: []string{},
			IntrospectionClients: []string{console.ClientID}, CreatedAt: now, UpdatedAt: now})
	}
	if err != nil {
		return err
	}
	x.Name, x.Scopes, x.Clients, x.ServiceAccounts = console.ResourceName, []string{}, []string{console.ClientID}, []string{}
	x.IntrospectionClients, x.OrgServiceAccounts, x.UpdatedAt = []string{console.ClientID}, false, now
	return tx.OAuthResources().Update(ctx, x)
}

// reservedClient は組み込みのクライアントか（管理 API では変えられない）。
func reservedClient(c port.Client) bool { return c.PublicID == console.ClientID }

// reservedResource は組み込みのリソースか（管理 API では変えられない）。
func (a *App) reservedResource(uri string) bool {
	base := a.cfg.Server.AdminConsoleURL
	return base != "" && uri == console.Resource(base)
}

// consoleToken は、アクセストークンが運営者の画面の、管理 API に向けたものかを返す（ADR 0145）。
func (a *App) consoleToken(g port.Grant, cl port.Client) bool {
	base := a.cfg.Server.AdminConsoleURL
	return a.plan.IsActive(feature.AdminConsole) && base != "" && reservedClient(cl) && g.Exchange == "" &&
		slices.Equal(g.Audiences, []string{console.Resource(base)})
}

// withConsole は、管理のリスナーで /console/ の道を運営者の画面に回す。画面が無ければ（フィーチャーがオフ、ほかの realm）
// 管理 API のまま。
func (a *App) withConsole(api http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.console != nil && (r.URL.Path == console.Prefix || strings.HasPrefix(r.URL.Path, console.Prefix+"/")) {
			metrics.SetRoute(r.Context(), console.Prefix+"/") // 管理 API への中継は、中継先の経路になる
			a.console.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	})
}

func (c *adminConsole) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == console.Prefix:
		http.Redirect(w, r, console.Prefix+"/", http.StatusMovedPermanently) // #nosec G710 -- 決まった同じオリジンの道
	case (p == console.Prefix+"/" || strings.HasPrefix(p, console.Prefix+"/assets/")) && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		c.files.serve(w, r)
	case p == console.Prefix+"/auth/login" && r.Method == http.MethodGet:
		c.sessions.Login(w, r)
	case p == console.CallbackPath && r.Method == http.MethodGet:
		c.sessions.Callback(w, r)
	case p == console.Prefix+"/auth/logout":
		c.sessions.Logout(w, r)
	case p == console.BackchannelPath:
		c.sessions.BackChannelLogout(w, r)
	case p == console.Prefix+"/session" && r.Method == http.MethodGet:
		c.sessions.Require(http.HandlerFunc(c.session)).ServeHTTP(w, r)
	case strings.HasPrefix(p, console.APIPrefix+"/"):
		c.sessions.Require(http.HandlerFunc(c.proxy)).ServeHTTP(w, r)
	default:
		writeError(w, http.StatusNotFound, "not_found")
	}
}

// session は画面のセッションの持ち主（ID トークンの sub・email・auth_time）と、アプリの側の設定に使う issuer を返す。トークンは返さない。
func (c *adminConsole) session(w http.ResponseWriter, r *http.Request) {
	s, err := c.sessions.Session(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "login_required")
		return
	}
	var claims struct {
		Email string `json:"email"`
	}
	_ = json.Unmarshal(s.Claims, &claims)
	writeJSON(w, http.StatusOK, map[string]any{"sub": s.Subject, "email": claims.Email, "auth_time": s.AuthTime.UTC().Format(time.RFC3339),
		"issuer": c.a.issuer})
}

// 中継する要求と応答のヘッダー。Cookie・Authorization・DPoP はブラウザから受けない。
var (
	consoleRequestHeaders  = []string{"Accept", "Content-Type", "If-Match", "If-None-Match", "Traceparent"}
	consoleResponseHeaders = []string{"Content-Type", "ETag", "Location", "Retry-After", "WWW-Authenticate", "X-Request-Id"}
)

// proxy は /console/api/… を、画面のセッションのトークンを付けて管理 API に通す（プロセスの中で）。
func (c *adminConsole) proxy(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, console.APIPrefix)
	if path != pathpkg.Clean(path) || (!strings.HasPrefix(path, "/v1/admin/") && path != "/v1/admin") {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "invalid_request")
		return
	}
	// 運営者の画面は既定の realm だけで動く（issuer にパスが無い）ので、htu は oidc.dpop.admin_url + 道。
	target := c.apiBase + path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	// 宛先は設定の管理 API の URL と、確かめた /v1/admin の道だけ。要求はネットワークに出さず、プロセスの中で通す（inProcess）。
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target, bytes.NewReader(body)) // #nosec G704 -- 上のとおり
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	for _, h := range consoleRequestHeaders {
		if v := r.Header.Values(h); len(v) > 0 {
			out.Header[h] = slices.Clone(v)
		}
	}
	// 管理 API の監査ログには、ブラウザの接続元を残す（プロセスの中で通すので、接続元はそのまま渡せる）。
	out.RemoteAddr = r.RemoteAddr
	if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
		out.Header["X-Forwarded-For"] = slices.Clone(v)
	}
	resp, err := c.sessions.Do(r, out, &http.Client{Transport: inProcess{c.api}})
	if errors.Is(err, bff.ErrNoSession) {
		writeError(w, http.StatusUnauthorized, "login_required")
		return
	}
	if err != nil {
		c.a.unavailable(w, r, err)
		return
	}
	defer resp.Body.Close()
	for _, h := range consoleResponseHeaders {
		if v := resp.Header.Values(h); len(v) > 0 {
			w.Header()[h] = v
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// inProcess は、外への要求をプロセスの中のハンドラで受ける RoundTripper（管理 API をネットワークに出さずに呼ぶ）。
type inProcess struct{ h http.Handler }

func (t inProcess) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := &bufferedResponse{header: http.Header{}, status: http.StatusOK}
	in := r.Clone(context.WithValue(r.Context(), httpKey{}, httpPair{w: rec, r: r}))
	in.RequestURI, in.Host = r.URL.RequestURI(), r.URL.Host
	if in.Body == nil {
		in.Body = http.NoBody
	}
	t.h.ServeHTTP(rec, in)
	return &http.Response{StatusCode: rec.status, Status: http.StatusText(rec.status), Header: rec.header,
		Body: io.NopCloser(bytes.NewReader(rec.body.Bytes())), ContentLength: int64(rec.body.Len()), Request: r,
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, nil
}

// bufferedResponse は inProcess の応答をためる。
type bufferedResponse struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if !b.wrote {
		b.status, b.wrote = status, true
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	return b.body.Write(p)
}

// consoleTokenShape は、Bearer の値が不透明なアクセストークン（atk_…）の形かを返す。JWT の形は受けない（組み込みのクライアントは不透明）。
func consoleTokenShape(key string) bool {
	tid, secret, ok := strings.Cut(key, ".")
	return ok && secret != "" && !strings.Contains(secret, ".") && id.Valid(id.AccessToken, tid)
}

// consolePrincipal は運営者の画面のアクセストークンを確かめ、運営者のセッションと同じ主体にする（ADR 0145）。受けるのは、
// 組み込みのクライアント・組み込みのリソース（aud）・DPoP の証明がそろったときだけ。ほかのアクセストークンは ok が偽（未認証）。
// トークンの検証は、認可に加えてログインの系列の今のセッションを確かめる（失効・停止・「自分ではない」がすぐ効く。0066）。
func (a *App) consolePrincipal(r *http.Request, scheme, key string) (adminPrincipal, string, bool, error) {
	var acc provider.Access
	var user port.User
	err := a.deps.Storage.View(r.Context(), func(ctx context.Context, tx port.Tx) error {
		var err error
		if acc, err = a.tokens.Validate(ctx, tx, a.realm.ID, key); err != nil {
			return err
		}
		if !a.consoleToken(acc.Grant, acc.Client) || acc.Token.JKT == "" {
			return provider.ErrInvalidToken
		}
		user, err = tx.Users().Get(ctx, a.realm.ID, acc.Grant.UserID)
		return err
	})
	if errors.Is(err, provider.ErrInvalidToken) || errors.Is(err, errs.NotFound) {
		return adminPrincipal{}, "", false, nil
	}
	if err != nil {
		return adminPrincipal{}, "", false, err
	}
	if err := a.checkResourceBinding(r.Context(), r, scheme, key, provider.Binding{JKT: acc.Token.JKT}, a.adminURLs(r.URL.Path)); err != nil {
		return adminPrincipal{}, "", false, err
	}
	g := acc.Grant
	ctx := &check.AuthContext{AMR: slices.Clone(g.AuthMethods), Factors: check.Factors(g.AuthMethods), AuthTime: g.AuthTime, Attested: true}
	return adminPrincipal{Type: port.PrincipalUser, ID: g.UserID, Actor: audit.Actor{Type: "user", ID: user.PublicID}, AuthenticatedAt: g.AuthTime,
		Context: ctx, Console: true}, g.SID, true, nil
}

// consoleChallenge は、運営者の画面のトークンで直近の認証が足りない（401 reauthentication_required）ときに、RFC 9470 の
// WWW-Authenticate を足す。画面は max_age を付けてログインし直す（ADR 0145）。
type consoleChallenge struct {
	http.ResponseWriter
	maxAge time.Duration
}

func (c *consoleChallenge) WriteHeader(status int) {
	if status == http.StatusUnauthorized && c.Header().Get("WWW-Authenticate") == "" {
		c.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP error="insufficient_user_authentication", max_age="%d"`, int64(c.maxAge/time.Second)))
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *consoleChallenge) Write(p []byte) (int, error) { return c.ResponseWriter.Write(p) }

func (c *consoleChallenge) Unwrap() http.ResponseWriter { return c.ResponseWriter }
