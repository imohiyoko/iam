package app

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/server/console"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/feature"
)

// 運営者の画面（フィーチャー admin_console。ADR 0145）を、本物の HTTPS の公開と管理の待ち受けで確かめる。

const consoleSecretEnv = "IAM_TEST_ADMIN_CONSOLE_SECRET"

type consoleEnv struct {
	l      *loginEnv
	issuer string
	admin  string
	http   *http.Client
}

func newConsoleEnv(t *testing.T, extra ...string) *consoleEnv {
	t.Helper()
	pub, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	adm, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	issuer, admin := "https://"+pub.Addr().String(), "https://"+adm.Addr().String()
	t.Setenv(consoleSecretEnv, strings.Repeat("s", 40))
	// httptest の TLS の待ち受けはどれも同じ証明書なので、先に作ったクライアントで公開の待ち受けを信じられる。
	probe := httptest.NewTLSServer(http.NotFoundHandler())
	trust := probe.Client()
	probe.Close()
	l := newLoginEnvDeps(t, func(c *config.Config) {
		c.Server.PublicURL = issuer
		c.Server.AdminConsoleURL, c.Server.AdminConsoleSecretEnv = admin, consoleSecretEnv
		c.OIDC.DPoP.AdminURL = admin
		c.Passkey.RPID, c.Passkey.Origins = "localhost", []string{"https://localhost"}
		names := append([]string{feature.AdminConsole, feature.DPoP, feature.ResourceIndicators}, extra...)
		for _, f := range feature.Registered() {
			if f.DefaultEnabled {
				names = append(names, f.Name)
			}
		}
		c.Features = &names
	}, feature.Registered(), func(d *Deps) {
		d.Clock.(*clock.Fake).Set(time.Now().UTC().Truncate(time.Second))
		d.ConsoleHTTP = trust
	})
	for _, s := range []struct {
		ln net.Listener
		h  http.Handler
	}{{pub, l.a.PublicHandler()}, {adm, l.a.AdminHandler()}} {
		srv := httptest.NewUnstartedServer(s.h)
		_ = srv.Listener.Close()
		srv.Listener = s.ln
		srv.StartTLS()
		t.Cleanup(srv.Close)
	}
	c := probe.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &consoleEnv{l: l, issuer: issuer, admin: admin, http: c}
}

// browser は Cookie を名前で持つ簡単なブラウザ（オリジンごとに分けない。名前が重ならないので足りる）。
type browser struct {
	t       *testing.T
	c       *http.Client
	cookies map[string]string
}

func (b *browser) do(method, u string, body io.Reader, hdr ...string) *http.Response {
	b.t.Helper()
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		b.t.Fatal(err)
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return resp
}

func (b *browser) json(method, u string, body io.Reader, hdr ...string) (int, map[string]any, http.Header) {
	b.t.Helper()
	resp := b.do(method, u, body, hdr...)
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

// consoleLogin は運営者の画面でログインする（画面 → 公開の authorize → ログイン → 戻り先）。
func (e *consoleEnv) consoleLogin(t *testing.T, b *browser, sessionToken string) {
	t.Helper()
	resp := b.do("GET", e.admin+"/console/auth/login?return_to=/console/", nil)
	resp.Body.Close()
	authURL, err := resp.Location()
	if err != nil || !strings.HasPrefix(authURL.String(), e.issuer+"/oauth2/authorize") {
		t.Fatalf("login: %d %v", resp.StatusCode, authURL)
	}
	q := authURL.Query()
	if q.Get("client_id") != console.ClientID || q.Get("resource") != e.admin+"/v1/admin" || q.Get("code_challenge_method") != "S256" ||
		q.Get("dpop_jkt") == "" || q.Get("max_age") != "900" {
		t.Fatalf("authorize request = %v", q)
	}
	resp = b.do("GET", authURL.String(), nil)
	resp.Body.Close()
	loc, _ := resp.Location()
	if loc == nil || loc.Path != "/login" {
		t.Fatalf("not sent to login: %d %v", resp.StatusCode, loc)
	}
	b.cookies[sessionCookie] = sessionToken
	resp = b.do("GET", e.issuer+loc.Query().Get("return_to"), nil)
	resp.Body.Close()
	cb, _ := resp.Location()
	if cb == nil || !strings.HasPrefix(cb.String(), e.admin+console.CallbackPath+"?") {
		t.Fatalf("callback: %d %v", resp.StatusCode, cb)
	}
	resp = b.do("GET", cb.String(), nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "/console/") || b.cookies["__Host-iam_console"] == "" {
		t.Fatalf("callback: %d %s %v", resp.StatusCode, body, b.cookies)
	}
}

func TestAdminConsoleLogin(t *testing.T) {
	e := newConsoleEnv(t)
	_, owner := e.l.operator(t, "root@example.com", role.RealmOwner)
	b := &browser{t: t, c: e.http, cookies: map[string]string{}}

	// ログインの前は、画面の API は 401 login_required（画面はこれでログインへ送る）。
	if code, out, _ := b.json("GET", e.admin+"/console/session", nil); code != 401 || out["error"] != "login_required" {
		t.Fatalf("session before login: %d %v", code, out)
	}
	resp := b.do("GET", e.admin+"/console/", nil)
	resp.Body.Close()
	// 画面のファイルは web/console をビルドしたときだけ入る（入っていなければ 503）。
	if (resp.StatusCode != 200 && resp.StatusCode != 503) || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("index: %d %v", resp.StatusCode, resp.Header)
	}

	e.consoleLogin(t, b, owner)
	if code, out, _ := b.json("GET", e.admin+"/console/session", nil); code != 200 || out["email"] != "root@example.com" || out["access_token"] != nil ||
		out["issuer"] != e.l.a.issuer {
		t.Fatalf("session: %d %v", code, out)
	}
	// 管理 API はトークンを中継して通る。権限の判定は管理 API のまま。
	code, out, _ := b.json("GET", e.admin+"/console/api/v1/admin/clients", nil)
	clients, _ := out["clients"].([]any)
	if code != 200 || !slices.ContainsFunc(clients, func(c any) bool { m, _ := c.(map[string]any); return m["client_id"] == console.ClientID }) {
		t.Fatalf("clients via console: %d %v", code, out)
	}
	// 組み込みのクライアントとリソースは、管理 API からは変えられない。
	if code, out, _ := b.json("POST", e.admin+"/console/api/v1/admin/clients/"+console.ClientID+":delete", nil); code != 403 || out["error"] != "reserved" {
		t.Fatalf("delete reserved client: %d %v", code, out)
	}
	if code, out := e.l.admin(t, "/v1/admin/clients/"+console.ClientID+":rotate-secret", owner, map[string]any{}); code != 403 || out["error"] != "reserved" {
		t.Fatalf("rotate reserved client: %d %v", code, out)
	}
	// 中継しない道と、別のサイトからの書き込みは断る。
	if code, _, _ := b.json("GET", e.admin+"/console/api/v1/me", nil); code != 404 {
		t.Fatalf("non-admin path: %d", code)
	}
	if code, _, _ := b.json("POST", e.admin+"/console/api/v1/admin/clients", strings.NewReader("{}"), "Origin", "https://evil.example", "Content-Type", "application/json"); code != 403 {
		t.Fatalf("cross-origin write: %d", code)
	}

	// 直近の認証（max_auth_age）を過ぎたら 401 reauthentication_required と RFC 9470 の WWW-Authenticate。
	e.l.advance(16 * time.Minute)
	code, out, hdr := b.json("GET", e.admin+"/console/api/v1/admin/clients", nil)
	if code != 401 || out["error"] != "reauthentication_required" ||
		!strings.Contains(hdr.Get("WWW-Authenticate"), `error="insufficient_user_authentication", max_age="900"`) {
		t.Fatalf("after max_auth_age: %d %v %v", code, out, hdr)
	}

	// ログアウトは画面の認可だけを失効させ、ブラウザのセッションは残す。
	resp = b.do("POST", e.admin+"/console/auth/logout", nil)
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if code, _, _ := b.json("GET", e.admin+"/console/session", nil); code != 401 {
		t.Fatalf("session after logout: %d", code)
	}
	if w := e.l.do(t, e.l.a.PublicHandler(), "GET", "/v1/me", nil, "Cookie", sessionCookie+"="+owner); w.Code != 200 {
		t.Fatalf("browser session after console logout: %d", w.Code)
	}
}

// TestAdminConsoleLineage は、ブラウザのログインの系列が終われば（ここではログアウト）、画面のトークンも管理 API で通らないことを確かめる。
func TestAdminConsoleLineage(t *testing.T) {
	e := newConsoleEnv(t)
	_, owner := e.l.operator(t, "root@example.com", role.RealmOwner)
	b := &browser{t: t, c: e.http, cookies: map[string]string{}}
	e.consoleLogin(t, b, owner)
	if code, out, h := b.json("GET", e.admin+"/console/api/v1/admin/clients", nil); code != 200 {
		t.Fatalf("before: %d %v %v", code, out, h)
	}
	w := e.l.do(t, e.l.a.PublicHandler(), "POST", "/v1/logout", nil, "Cookie", sessionCookie+"="+owner)
	if w.Code != 204 && w.Code != 200 {
		t.Fatalf("logout: %d %s", w.Code, w.Body)
	}
	if code, out, _ := b.json("GET", e.admin+"/console/api/v1/admin/clients", nil); code != 401 {
		t.Fatalf("after the lineage ended: %d %v", code, out)
	}
}

// TestAdminConsoleTokenOnlyForConsole は、ほかの連携先が管理 API のリソースを要求できず、普通の連携先のトークンも管理 API では
// 通らないことを確かめる。
func TestAdminConsoleTokenOnlyForConsole(t *testing.T) {
	e := newConsoleEnv(t)
	_, owner := e.l.operator(t, "root@example.com", role.RealmOwner)
	rp := e.l.registerRP(t, owner, map[string]any{"token_endpoint_auth_method": "client_secret"})
	v := url.Values{"response_type": {"code"}, "client_id": {rp.clientID}, "redirect_uri": {rp.redirect}, "scope": {"openid"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"}, "resource": {e.admin + "/v1/admin"}, "state": {"s"}}
	b := &browser{t: t, c: e.http, cookies: map[string]string{sessionCookie: owner}}
	resp := b.do("GET", e.issuer+"/oauth2/authorize?"+v.Encode(), nil)
	resp.Body.Close()
	loc, _ := resp.Location()
	if loc == nil || loc.Query().Get("error") != "invalid_target" {
		t.Fatalf("other client asking for the admin resource: %d %v", resp.StatusCode, loc)
	}
	// 管理 API からは、組み込みのリソースを変えられない。
	lw := e.l.do(t, e.l.a.AdminHandler(), "GET", "/v1/admin/oauth/resources", nil, "Authorization", "Bearer "+owner)
	var out map[string]any
	_ = json.Unmarshal(lw.Body.Bytes(), &out)
	list, _ := out["resources"].([]any)
	if lw.Code != 200 || len(list) != 1 {
		t.Fatalf("resources: %d %v", lw.Code, out)
	}
	rid, _ := list[0].(map[string]any)["id"].(string)
	w := e.l.do(t, e.l.a.AdminHandler(), "POST", "/v1/admin/oauth/resources/"+rid+":delete", nil, "Authorization", "Bearer "+owner)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "reserved") {
		t.Fatalf("delete reserved resource: %d %s", w.Code, w.Body)
	}
}

func TestAdminConsoleOff(t *testing.T) {
	l := senderEnv(t, nil, feature.DPoP)
	w := l.do(t, l.a.AdminHandler(), "GET", "/console/", nil)
	if w.Code != 404 {
		t.Fatalf("console while off: %d", w.Code)
	}
}

func TestAdminConsoleFiles(t *testing.T) {
	f := loadConsoleFiles(fstest.MapFS{
		"index.html":             {Data: []byte("<!doctype html>console")},
		"assets/index-abc.js":    {Data: []byte("js")},
		"assets/display-init.js": {Data: []byte("init")},
	})
	for _, c := range []struct {
		path, cache string
		status      int
	}{
		{"/console/", "no-cache", 200},
		{"/console/assets/index-abc.js", "immutable", 200},
		{"/console/assets/display-init.js", "max-age=300", 200},
		{"/console/assets/missing.js", "", 404},
		{"/console/assets/../index.html", "", 404},
	} {
		w := httptest.NewRecorder()
		f.serve(w, httptest.NewRequest("GET", c.path, nil))
		if w.Code != c.status || !strings.Contains(w.Header().Get("Cache-Control"), c.cache) {
			t.Errorf("%s: %d %q", c.path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
	w := httptest.NewRecorder()
	consoleFiles{}.serve(w, httptest.NewRequest("GET", "/console/", nil))
	if w.Code != 503 {
		t.Fatalf("not built: %d", w.Code)
	}
}

// TestAdminConsolePasskeyRequired は、passkey 以外のログインの画面のトークンでは管理 API が 401 passkey_required になり、
// 画面が passkey=1 を付けてログインし直すと、今のログインを使い回さない（prompt=login）ことを確かめる（ADR 0152）。
// 画面は passkey_required ではログインへ自動で送らない（送ると同じログインが使い回されて回り続ける）。
func TestAdminConsolePasskeyRequired(t *testing.T) {
	e := newConsoleEnv(t)
	e.l.a.cfg.Security.Operator.RequirePasskey = true
	_, link := e.l.operator(t, "root@example.com", role.RealmOwner)
	b := &browser{t: t, c: e.http, cookies: map[string]string{}}
	e.consoleLogin(t, b, link)
	if code, out, _ := b.json("GET", e.admin+"/console/api/v1/admin/clients", nil); code != 401 || out["error"] != "passkey_required" {
		t.Fatalf("console with a link session: %d %v", code, out)
	}
	e.l.advance(time.Second) // prompt=login は、要求より前のログインを使わない
	resp := b.do("GET", e.admin+"/console/auth/login?passkey=1&return_to=/console/", nil)
	resp.Body.Close()
	authURL, err := resp.Location()
	if err != nil || authURL.Query().Get("prompt") != "login" {
		t.Fatalf("passkey re-login: %d %v", resp.StatusCode, authURL)
	}
	// prompt=login なので、ログイン済みのブラウザでもログイン画面に回す。
	b.cookies[sessionCookie] = link
	resp = b.do("GET", authURL.String(), nil)
	resp.Body.Close()
	if loc, _ := resp.Location(); loc == nil || loc.Path != "/login" {
		t.Fatalf("not sent to login: %d %v", resp.StatusCode, loc)
	}
	// ふつうのログインでは付けない。
	resp = b.do("GET", e.admin+"/console/auth/login?return_to=/console/", nil)
	resp.Body.Close()
	if u, _ := resp.Location(); u == nil || u.Query().Get("prompt") != "" {
		t.Fatalf("plain login: %v", u)
	}
}
