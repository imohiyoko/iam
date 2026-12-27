package app

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/cli"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// iam-cli（ADR 0151）を、本物の HTTPS のサーバーにつないで通しで確かめる。

type memSecrets struct {
	mu sync.Mutex
	m  map[string]string
}

func (s *memSecrets) Get(k string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.m[k]; ok {
		return v, nil
	}
	return "", cli.ErrNoSecret
}

func (s *memSecrets) Set(k, v string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = v
	return nil
}

func (s *memSecrets) Delete(k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

// kind は種類が kind の秘密（プロファイルは1つの試験だけで使う）。
func (s *memSecrets) kind(kind string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if strings.HasSuffix(k, "|"+kind) {
			return v
		}
	}
	return ""
}

// answers は決めた答えを順に返す Prompt。聞かれすぎたら失敗する。
type answers struct {
	t *testing.T
	q []func() string
}

func (a *answers) next(label string) (string, error) {
	if len(a.q) == 0 {
		a.t.Fatalf("unexpected prompt %q", label)
	}
	f := a.q[0]
	a.q = a.q[1:]
	return f(), nil
}
func (a *answers) Secret(_ context.Context, label string) (string, error) { return a.next(label) }
func (a *answers) UseStdin()                                              {}
func (a *answers) Line(_ context.Context, label string) (string, error)   { return a.next(label) }

func say(s string) func() string { return func() string { return s } }

type cliEnv struct {
	*e2e
	owner, acme, client, resource string
	secret                        []byte
	app                           *cli.App
	store                         *memSecrets
	prompt                        *answers
	out, errs                     bytes.Buffer
}

const cliPassword = "a long and memorable passphrase"

// newCLIEnv は、パスワードと TOTP を持ち、共有 Org（acme）に所属する pat と、公開クライアント・リソースのある環境。
func newCLIEnv(t *testing.T) *cliEnv {
	t.Helper()
	e := &cliEnv{store: &memSecrets{m: map[string]string{}}, prompt: &answers{t: t}, resource: ordersAPI}
	e.e2e = newE2EWith(t, func(c *config.Config) {
		names := []string{feature.Password, feature.OrgLoginPolicy, feature.DeviceRecognition, feature.ResourceIndicators}
		for _, f := range feature.Registered() {
			if f.DefaultEnabled {
				names = append(names, f.Name)
			}
		}
		c.Features = &names
		c.Security.Password.Argon2 = config.Argon2{MemoryKiB: 8, Iterations: 1, Parallelism: 1}
	}, feature.Registered())
	l := e.l
	_, e.owner = l.operator(t, "root@example.com", role.RealmOwner)
	_, boss := l.login(t, "boss@example.com")
	e.acme = l.sharedOrg(t, boss, "Acme")
	pat := l.join(t, boss, e.acme, "pat@example.com", "member")
	if code, out := l.mePost(t, pat, "/v1/me/password:set", map[string]string{"password": cliPassword}); code != 204 {
		t.Fatalf("set password: %d %v", code, out)
	}
	var code int
	if e.secret, code, _, _ = l.enrollTOTP(t, pat); code != 200 {
		t.Fatalf("totp: %d", code)
	}
	e.client = l.registerRP(t, e.owner, map[string]any{"token_endpoint_auth_method": "none", "redirect_uris": []string{"http://127.0.0.1/callback"}}).clientID
	if code, out := l.admin(t, "/v1/admin/oauth/resources", e.owner, map[string]any{"uri": e.resource, "name": "Orders", "scopes": []string{"orders:read"},
		"clients": []string{e.client}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	e.app = &cli.App{Version: "test", Dir: t.TempDir(), Keyring: e.store, Prompt: e.prompt, Stdout: &e.out, Stderr: &e.errs,
		Transport: e.http.Transport, Now: l.e.deps.Clock.Now, Lock: func(context.Context, string) (func(), error) { return func() {}, nil }}
	e.ok(t, "profile", "set", "-url", e.issuer+"/", "-email", "pat@example.com", "-org", e.acme, "-client-id", e.client, "-resource", e.resource, "-scope", "orders:read")
	return e
}

func (e *cliEnv) run(args ...string) (string, error) {
	e.out.Reset()
	e.errs.Reset()
	err := e.app.Run(context.Background(), args)
	return strings.TrimSpace(e.out.String()), err
}

func (e *cliEnv) ok(t *testing.T, args ...string) string {
	t.Helper()
	out, err := e.run(args...)
	if err != nil {
		t.Fatalf("iam-cli %v: %v\n%s", args, err, e.errs.String())
	}
	return out
}

func (e *cliEnv) fails(t *testing.T, want string, args ...string) {
	t.Helper()
	if out, err := e.run(args...); err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("iam-cli %v: out %q err %v, want %q", args, out, err, want)
	}
}

// totp は、前に使った時間窓と重ならないコードを答える。
func (e *cliEnv) totp(t *testing.T) func() string {
	return func() string { e.l.advance(30 * time.Second); return e.l.code(t, e.secret) }
}

// introspect はリソースサーバーとしてトークンを確かめる。
func (e *cliEnv) introspect(t *testing.T, token string) map[string]any {
	t.Helper()
	api := e.l.registerRP(t, e.owner, map[string]any{"token_endpoint_auth_method": "client_secret", "redirect_uris": []string{"https://api.example.com/cb"}})
	return api.introspect(t, token)
}

func TestCLIPasswordLogin(t *testing.T) {
	e := newCLIEnv(t)
	e.fails(t, "ログインしていないか", "token")

	// 違うパスワードは預けない。違うコードは聞き直す。
	e.prompt.q = []func() string{say("wrong password here")}
	e.fails(t, "メールアドレスとパスワードを確かめて", "login")
	if len(e.store.m) != 0 {
		t.Fatalf("stored after a failed login: %d", len(e.store.m))
	}
	e.prompt.q = []func() string{say(cliPassword), say("not a code"), e.totp(t)}
	e.ok(t, "login")
	if e.store.kind("password") != cliPassword || e.store.kind("device") == "" {
		t.Fatal("password or device was not kept")
	}
	for _, s := range []string{cliPassword, e.store.kind("session")} {
		if strings.Contains(e.out.String()+e.errs.String(), s) {
			t.Fatal("secret in the output")
		}
	}
	if out := e.ok(t, "status"); !strings.Contains(out, "pat@example.com") || !strings.Contains(out, e.acme) || !strings.Contains(out, "pwd") {
		t.Fatalf("status: %s", out)
	}

	// サービスの API 向けのトークン：向き先・Org・スコープが付く。残っていれば使い回し、-refresh なら取り直す。
	first := e.ok(t, "token")
	in := e.introspect(t, first)
	if in["active"] != true || in["aud"].([]any)[0] != e.resource || in["org_id"] != e.acme || in["scope"] != "openid email orders:read" {
		t.Fatalf("introspect: %v", in)
	}
	if again := e.ok(t, "token"); again != first {
		t.Fatal("token was not reused")
	}
	second := e.ok(t, "token", "-refresh")
	if second == first {
		t.Fatal("token was not refreshed")
	}
	// リフレッシュトークンが使えなくなっても、セッションがあれば取り直す。
	for k := range e.store.m {
		if strings.HasSuffix(k, "|refresh") {
			e.store.m[k] = "bogus"
		}
	}
	third := e.ok(t, "token", "-refresh")

	// 2回目のログインは預けたパスワードを使い、コードだけを聞く。知っている端末なので通知は増えない。前のセッションは失効する。
	old := e.ok(t, "token", "-session")
	if _, err := e.l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	notes := e.l.notes.count()
	e.prompt.q = []func() string{e.totp(t)}
	e.ok(t, "login")
	if _, err := e.l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := e.l.notes.count(); n != notes {
		t.Fatalf("a known device was notified: %d", n-notes)
	}
	if code := e.me(t, old); code != 401 {
		t.Fatalf("previous session: %d", code)
	}
	if in := e.introspect(t, third); in["active"] != false {
		t.Fatalf("previous token: %v", in)
	}

	// ログアウトでサーバーの側も失効する。預けたパスワードは残り、-forget-password で消える。
	at, session := e.ok(t, "token"), e.ok(t, "token", "-session")
	e.ok(t, "logout")
	if code := e.me(t, session); code != 401 {
		t.Fatalf("session after logout: %d", code)
	}
	if in := e.introspect(t, at); in["active"] != false {
		t.Fatalf("token after logout: %v", in)
	}
	if e.store.kind("password") == "" || e.store.kind("session") != "" || e.store.kind("refresh") != "" {
		t.Fatal("logout kept or dropped the wrong secrets")
	}
	e.ok(t, "logout", "-forget-password")
	if e.store.kind("password") != "" {
		t.Fatal("password was not forgotten")
	}
	e.ok(t, "profile", "remove")
	if len(e.store.m) != 0 {
		t.Fatalf("secrets after remove: %d", len(e.store.m))
	}
}

func (e *cliEnv) me(t *testing.T, session string) int {
	t.Helper()
	return e.l.do(t, e.l.a.PublicHandler(), "GET", "/v1/me", nil, "Authorization", "Bearer "+session).Code
}

// 会社が許したネットワークの外からは、CLI でも入れず、別の Org に黙って入ることもない。
func TestCLIOrgNetworkPolicy(t *testing.T) {
	e := newCLIEnv(t)
	_, boss := e.l.login(t, "boss@example.com")
	allow := func(cidr string) {
		t.Helper()
		if code, out := e.l.putSettings(t, boss, e.acme, map[string]any{"login_policy": map[string]any{"ip_allowlist": []string{cidr}}}); code != 200 {
			t.Fatalf("put ip: %d %v", code, out)
		}
	}
	allow("10.0.0.0/8")
	e.prompt.q = []func() string{say(cliPassword), e.totp(t)}
	e.fails(t, "今のネットワーク", "login")
	if e.store.kind("session") != "" || e.store.kind("password") != "" {
		t.Fatal("a refused login was kept")
	}
	allow("127.0.0.0/8")
	e.prompt.q = []func() string{say(cliPassword), e.totp(t)}
	e.ok(t, "login")
	if in := e.introspect(t, e.ok(t, "token")); in["org_id"] != e.acme {
		t.Fatalf("introspect: %v", in)
	}
}

// 連携先ごとの使える人の絞り込み（ADR 0149）は、CLI のセッションからの認可にも、発行済みのトークンにも効く。
func TestCLIAppAccess(t *testing.T) {
	e := newCLIEnv(t)
	e.prompt.q = []func() string{say(cliPassword), e.totp(t)}
	e.ok(t, "login")
	issued := e.ok(t, "token")
	put := func(users ...string) {
		t.Helper()
		if code, out := e.l.adminDo(t, "PUT", e.owner, accessPath("client", e.client), map[string]any{"orgs": []string{}, "groups": []string{}, "users": users}); code != 200 {
			t.Fatalf("put app access: %d %v", code, out)
		}
	}
	put(e.l.userID(t, "boss@example.com"))
	if in := e.introspect(t, issued); in["active"] != false {
		t.Fatalf("issued token: %v", in)
	}
	e.fails(t, "使うことを許されていません", "token", "-refresh")
	put(e.l.userID(t, "pat@example.com"))
	e.ok(t, "token", "-refresh")
}

// ブラウザでのログイン：127.0.0.1 の待ち受けでコードを受け取る。state の合わない要求では終わらない。
func TestCLIBrowserLogin(t *testing.T) {
	e := newCLIEnv(t)
	get := func(u string) int {
		resp, err := http.Get(u) // #nosec G107 -- 試験の待ち受け
		if err != nil {
			t.Error(err)
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	var wg sync.WaitGroup
	e.app.OpenBrowser = func(authURL string) error {
		wg.Add(1)
		go func() {
			defer wg.Done()
			u, _ := url.Parse(authURL)
			cb := u.Query().Get("redirect_uri")
			if !strings.HasPrefix(cb, "http://127.0.0.1:") {
				t.Errorf("redirect_uri = %s", cb)
			}
			if code := get(cb + "?code=stolen&state=bogus"); code != 400 {
				t.Errorf("bogus state: %d", code)
			}
			_, cookie := e.l.login(t, "boss@example.com")
			req, _ := http.NewRequest("GET", authURL, nil)
			req.AddCookie(&http.Cookie{Name: sessionCookie, Value: cookie})
			resp, err := e.http.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			_ = resp.Body.Close()
			if code := get(resp.Header.Get("Location")); code != 200 {
				t.Errorf("callback: %d", code)
			}
		}()
		return nil
	}
	e.ok(t, "login", "-browser")
	wg.Wait()
	if !strings.Contains(e.errs.String(), "違う人で") { // 登録は pat、ブラウザは boss
		t.Fatalf("no notice about the account: %s", e.errs.String())
	}
	at := e.ok(t, "token")
	if in := e.introspect(t, at); in["active"] != true || in["sub"] != e.l.userID(t, "boss@example.com") || in["org_id"] != e.acme {
		t.Fatalf("introspect: %v", in)
	}
	e.ok(t, "status")
	at = e.ok(t, "token")
	e.ok(t, "logout")
	if in := e.introspect(t, at); in["active"] != false {
		t.Fatalf("token after logout: %v", in)
	}
}

// 保管庫の無い環境：トークンだけを 0600 のファイルに置き、パスワードは置かない。
func TestCLIFileStore(t *testing.T) {
	e := newCLIEnv(t)
	e.ok(t, "profile", "set", "-store", "file")
	e.prompt.q = []func() string{say(cliPassword), e.totp(t)}
	e.ok(t, "login")
	path := filepath.Join(e.app.Dir, "secrets-default.json")
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte("|session")) || bytes.Contains(b, []byte(cliPassword)) || bytes.Contains(b, []byte("|password")) {
		t.Fatalf("secrets file: %v", err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", st.Mode())
	}
	if len(e.store.m) != 0 {
		t.Fatal("the keyring was used")
	}
	e.ok(t, "token")

	// 登録の URL を変えたら、前のログインは持ち越さない。
	e.ok(t, "profile", "set", "-url", "https://other.example.com")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("secrets survived the change of the server: %v", err)
	}
}
