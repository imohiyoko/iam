package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type mapSecrets map[string]string

func (m mapSecrets) Get(k string) (string, error) {
	if v, ok := m[k]; ok {
		return v, nil
	}
	return "", ErrNoSecret
}
func (m mapSecrets) Set(k, v string) error { m[k] = v; return nil }
func (m mapSecrets) Delete(k string) error { delete(m, k); return nil }

// brokenSecrets は保管庫の無い環境。
type brokenSecrets struct{}

func (brokenSecrets) Get(string) (string, error) { return "", errors.New("no secret service") }
func (brokenSecrets) Set(string, string) error   { return errors.New("no secret service") }
func (brokenSecrets) Delete(string) error        { return errors.New("no secret service") }

// flaky は、down の間は使えず、ro の間は書けない保管庫。
type flaky struct {
	mapSecrets
	down, ro bool
}

var errDown = errors.New("keyring is down")

func (f *flaky) Get(k string) (string, error) {
	if f.down {
		return "", errDown
	}
	return f.mapSecrets.Get(k)
}
func (f *flaky) Set(k, v string) error {
	if f.down || f.ro {
		return errDown
	}
	return f.mapSecrets.Set(k, v)
}
func (f *flaky) Delete(k string) error {
	if f.down {
		return errDown
	}
	return f.mapSecrets.Delete(k)
}

type fixedPrompt struct{ secret, line string }

func (p fixedPrompt) Secret(context.Context, string) (string, error) { return p.secret, nil }
func (p fixedPrompt) UseStdin()                                      {}
func (p fixedPrompt) Line(context.Context, string) (string, error)   { return p.line, nil }

func newTestApp(t *testing.T, s Secrets) (*App, *bytes.Buffer) {
	t.Helper()
	out := &bytes.Buffer{}
	return &App{Version: "test", Dir: t.TempDir(), Keyring: s, Prompt: fixedPrompt{"pw", "12 34 56"}, Stdout: out, Stderr: out,
		Lock: func(context.Context, string) (func(), error) { return func() {}, nil }}, out
}

func TestProfileURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://id.example.com": true, "https://id.example.com/realms/acme/": true, "http://localhost:8080": true, "http://127.0.0.1:8080": true,
		"http://id.example.com": false, "ftp://localhost": false, "https://user:pw@id.example.com": false, "https://id.example.com?x=1": false, "id.example.com": false, "": false,
	} {
		if err := (&Profile{URL: u}).validate(); (err == nil) != ok {
			t.Errorf("%q: %v", u, err)
		}
	}
}

// 転送先にパスワードを送らない。
func TestLoginDoesNotFollowRedirects(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	a, _ := newTestApp(t, mapSecrets{})
	if err := a.Run(t.Context(), []string{"profile", "set", "-url", srv.URL, "-email", "pat@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Run(t.Context(), []string{"login"}); err == nil || leaked {
		t.Fatalf("err %v, leaked %v", err, leaked)
	}
}

// 保管庫が使えなければ、パスワードを送る前に止まり、代わりの置き場所を示す。
func TestLoginStopsWithoutKeyring(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	a, _ := newTestApp(t, brokenSecrets{})
	if err := a.Run(t.Context(), []string{"profile", "set", "-url", srv.URL, "-email", "pat@example.com"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Run(t.Context(), []string{"login"}); err == nil || !strings.Contains(err.Error(), "-store file") || called {
		t.Fatalf("err %v, called %v", err, called)
	}
}

// フローを始める方式（SMS など）は、始めてからコードを送る。端末でできない方式だけなら、受け取ったセッションを捨てて止まる。
func TestSecondFactorMethods(t *testing.T) {
	var methods []string
	var paths []string
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		res := map[string]any{"token": "full", "expires_at": "2100-01-01T00:00:00Z"}
		switch r.URL.Path {
		case "/v1/login/password":
			res = map[string]any{"token": "restricted", "expires_at": "2100-01-01T00:00:00Z", "next": "second_factor", "second_factor_methods": methods}
		case "/v1/login/second-factor/sms:begin":
			res = map[string]any{"flow_id": "f1", "payload": map[string]any{}}
		case "/v1/login/second-factor/sms:complete":
			_ = json.NewDecoder(r.Body).Decode(&sent)
		case "/v1/logout":
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(res)
	}))
	defer srv.Close()
	a, _ := newTestApp(t, mapSecrets{})
	if err := a.Run(t.Context(), []string{"profile", "set", "-url", srv.URL, "-email", "pat@example.com"}); err != nil {
		t.Fatal(err)
	}
	methods = []string{"passkey", "sms"}
	if err := a.Run(t.Context(), []string{"login"}); err != nil {
		t.Fatal(err)
	}
	if p, _ := sent["payload"].(map[string]any); sent["flow_id"] != "f1" || p["code"] != "123456" {
		t.Fatalf("sent %v", sent)
	}
	paths, methods = nil, []string{"passkey"}
	if err := a.Run(t.Context(), []string{"login"}); err == nil || !strings.Contains(err.Error(), "-browser") {
		t.Fatalf("passkey only: %v", err)
	}
	if paths[len(paths)-1] != "/v1/logout" {
		t.Fatalf("restricted session was left: %v", paths)
	}
}

func TestErrorsDropControlCharacters(t *testing.T) {
	e := &apiError{Status: 403, Code: "x\x1b[2J", Reasons: []string{"a\u009bb"}}
	if s := e.Error(); strings.ContainsAny(s, "\x1b\u009b") {
		t.Fatalf("%q", s)
	}
}

func do(t *testing.T, a *App, args ...string) {
	t.Helper()
	if err := a.Run(t.Context(), args); err != nil {
		t.Fatalf("%v: %v", args, err)
	}
}

func loginServer(t *testing.T, paths *[]string) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*paths = append(*paths, r.URL.Path+" "+r.Header.Get("Authorization"))
		w.Header().Add("Set-Cookie", deviceCookiePrefix+"=d1; Path=/; Secure")
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "ses", "expires_at": "2100-01-01T00:00:00Z"})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// 保管庫に書けなければ、受け取ったセッションを失効させてから失敗にする（端末の印を書けない段で止まらない）。
func TestLoginDiscardsSessionWhenStoreIsReadOnly(t *testing.T) {
	var paths []string
	srv := loginServer(t, &paths)
	a, _ := newTestApp(t, &flaky{mapSecrets: mapSecrets{}, ro: true})
	do(t, a, "profile", "set", "-url", srv.URL, "-email", "pat@example.com")
	if err := a.Run(t.Context(), []string{"login"}); err == nil {
		t.Fatal("login succeeded")
	}
	if last := paths[len(paths)-1]; last != "/v1/logout Bearer ses" {
		t.Fatalf("requests: %v", paths)
	}
}

// 前のトークンを消せない間は、トークンの向き先だけを変えない。置き場所ごと変えるなら、残った秘密は二度と使わない。
func TestProfileChangeWithBrokenStore(t *testing.T) {
	var paths []string
	srv := loginServer(t, &paths)
	s := &flaky{mapSecrets: mapSecrets{}}
	a, _ := newTestApp(t, s)
	do(t, a, "profile", "set", "-url", srv.URL, "-email", "pat@example.com")
	do(t, a, "login")
	s.down = true
	if err := a.Run(t.Context(), []string{"profile", "set", "-org", "org_2"}); err == nil {
		t.Fatal("org changed while the old session is kept")
	}
	if p, _ := a.profile("default"); p.Org != "" {
		t.Fatalf("org = %q", p.Org)
	}
	do(t, a, "profile", "set", "-store", "file")
	s.down = false
	do(t, a, "profile", "set", "-store", "keyring")
	if err := a.Run(t.Context(), []string{"token", "-session"}); !errors.Is(err, errLoginRequired) {
		t.Fatalf("a leftover session was used: %v", err)
	}
}

// 設定の置き場所が違えば、同じ名前・URL・メールでも秘密を共有しない（ロックも別なので）。
func TestSecretsAreSeparatePerDirectory(t *testing.T) {
	var paths []string
	srv := loginServer(t, &paths)
	s := mapSecrets{}
	a, _ := newTestApp(t, s)
	b, _ := newTestApp(t, s)
	for _, x := range []*App{a, b} {
		do(t, x, "profile", "set", "-url", srv.URL, "-email", "pat@example.com")
	}
	do(t, a, "login")
	if err := b.Run(t.Context(), []string{"token", "-session"}); !errors.Is(err, errLoginRequired) {
		t.Fatalf("shared: %v", err)
	}
}

// 別のプロファイルを同時に登録しても、どちらも残る。
func TestConcurrentProfileSet(t *testing.T) {
	a, _ := newTestApp(t, mapSecrets{})
	a.Stdout, a.Stderr = io.Discard, io.Discard
	var mu sync.Mutex
	locks := map[string]*sync.Mutex{}
	a.Lock = func(_ context.Context, path string) (func(), error) {
		mu.Lock()
		l := locks[path]
		if l == nil {
			l = &sync.Mutex{}
			locks[path] = l
		}
		mu.Unlock()
		l.Lock()
		return l.Unlock, nil
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := a.Run(t.Context(), []string{"profile", "set", "-profile", fmt.Sprint("p", i), "-url", "https://id.example.com"}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if c, err := a.loadConfig(); err != nil || len(c.Profiles) != 20 {
		t.Fatalf("%d profiles, %v", len(c.Profiles), err)
	}
}
