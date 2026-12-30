package app

import (
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
)

// 本人の画面（ADR 0144）を配る経路を確かめる。画面の中身は web/account のビルドで、ここではビルドの有無によらない。

func TestAccountUIRouting(t *testing.T) {
	l := newHistoryEnv(t, nil, nil)
	h := l.a.PublicHandler()
	want := http.StatusServiceUnavailable
	if newAccountUI(l.a).index != nil {
		want = http.StatusOK
	}
	w := l.do(t, h, "GET", "/account/", nil)
	if w.Code != want {
		t.Fatalf("GET /account/: %d, want %d", w.Code, want)
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", csp)
	}
	if w := l.do(t, h, "GET", "/account", nil); w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/account/" {
		t.Fatalf("GET /account: %d %q", w.Code, w.Header().Get("Location"))
	}
	// API は今までどおり。
	if w := l.do(t, h, "GET", "/healthz", nil); w.Code != 200 {
		t.Fatalf("healthz: %d", w.Code)
	}
}

func TestAccountUIFiles(t *testing.T) {
	l := newHistoryEnv(t, nil, nil)
	u := loadAccountUI(l.a, fstest.MapFS{
		"index.html":             {Data: []byte(`<!doctype html><title>アカウント</title>`)},
		"assets/index-abc.js":    {Data: []byte("console.log(1)")},
		"assets/display-init.js": {Data: []byte("(()=>{})()")},
		"assets/licenses.txt":    {Data: []byte("# Licenses")},
		".gitkeep":               {},
	})
	w := l.do(t, u, "GET", "/account/", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Header().Get("Cache-Control") != "no-cache" ||
		!strings.Contains(w.Body.String(), "アカウント") {
		t.Fatalf("index: %d %v %s", w.Code, w.Header(), w.Body)
	}
	if w := l.do(t, u, "GET", "/account/assets/index-abc.js", nil); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %v", w.Code, w.Header())
	}
	for _, f := range []string{"display-init.js", "licenses.txt"} {
		if w := l.do(t, u, "GET", "/account/assets/"+f, nil); w.Code != 200 || w.Header().Get("Cache-Control") != "public, max-age=300" {
			t.Fatalf("%s: %d %v", f, w.Code, w.Header())
		}
	}
	for _, p := range []string{"/account/.gitkeep", "/account/index.html", "/account/assets/nope.js", "/account/assets/../index.html",
		"/account/assets/a/b.js", "/account/assets/", "/account/other"} {
		if w := l.do(t, u, "GET", p, nil); w.Code != 404 {
			t.Fatalf("%s: %d", p, w.Code)
		}
	}
	if w := l.do(t, u, "POST", "/account/", nil); w.Code != 405 {
		t.Fatalf("POST: %d", w.Code)
	}
	u = loadAccountUI(l.a, fstest.MapFS{".gitkeep": {}})
	if w := l.do(t, u, "GET", "/account/", nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("not built: %d", w.Code)
	}
}

// 認証手段の管理（ADR 0162）はいつも使えるので、ほかのフィーチャーが動いていなくても画面を配る。
func TestAccountUIWithoutFeatures(t *testing.T) {
	l := newLoginEnv(t)
	h := l.a.PublicHandler()
	if w := l.do(t, loadAccountUI(l.a, fstest.MapFS{"index.html": {Data: []byte("x")}}), "GET", "/account/", nil); w.Code != 200 {
		t.Fatalf("GET /account/: %d", w.Code)
	}
	if w := l.do(t, h, "GET", "/auth/login?return_to=/account/", nil); w.Code != http.StatusSeeOther {
		t.Fatalf("auth/login: %d", w.Code)
	}
}

// ログイン切れの画面が送る /auth/login は、同じオリジンのパスだけを戻り先にしてホスト型のログイン画面に回す。
func TestAccountUIAuthLogin(t *testing.T) {
	l := newHistoryEnv(t, nil, nil)
	h := l.a.PublicHandler()
	for q, want := range map[string]string{
		"?return_to=%2Faccount%2F%23%2Factivity":           "/login?return_to=%2Faccount%2F%23%2Factivity",
		"?return_to=%2F%2Fevil.example":                    "/login",
		"?return_to=https%3A%2F%2Fevil.example":            "/login",
		"?return_to=%2Faccount%2F&reason=passkey_required": "/login?reason=passkey_required&return_to=%2Faccount%2F",
		"?reason=nope": "/login",
		"":             "/login",
	} {
		w := l.do(t, h, "GET", "/auth/login"+q, nil)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != want {
			t.Fatalf("%q: %d %q, want %q", q, w.Code, w.Header().Get("Location"), want)
		}
	}
}
