package app

import (
	"embed"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// 本人の画面（ADR 0144）。web/account を imohiyoko-ui でビルドしたものを accountweb に置き、ここで配る。
// 画面は公開 API（/v1/me/…）を同じオリジンから Cookie で呼ぶだけで、ログインと本人の判定は API がする。
//
//	GET /account/             画面（index.html）。いまはアクセス履歴だけなので、フィーチャー access_history が動いていなければ 404
//	GET /account/assets/{f}   ビルドした JS・CSS
//	GET /auth/login?return_to=…  画面がログイン切れ（401）で送る先（imohiyoko-ui の決まり）。ホスト型のログイン画面に回す
//
// ビルドしたファイルはコミットしない。Node でビルドせずに go build したバイナリでは、画面は 503 で「ビルドされていない」と返す。

//go:embed all:accountweb
var accountWebFS embed.FS

const (
	accountPrefix = "/account/"
	authLoginPath = "/auth/login"
)

type accountUI struct {
	a     *App
	files fs.FS
	// built はビルドした画面が入っているか（index.html があるか）。
	built bool
}

func newAccountUI(a *App) *accountUI {
	sub, err := fs.Sub(accountWebFS, "accountweb")
	if err != nil {
		panic(err) // 埋め込みの名前の誤り。起動時に必ず気づく
	}
	_, err = fs.Stat(sub, "index.html")
	return &accountUI{a: a, files: sub, built: err == nil}
}

// isAccountUI は本人の画面のパスかを返す。
func isAccountUI(p string) bool {
	return p == "/account" || strings.HasPrefix(p, accountPrefix) || p == authLoginPath
}

func (u *accountUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", hostedCSP)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == authLoginPath {
		to := u.a.base + "/login"
		if rt := safeReturnTo(r.URL.Query().Get("return_to")); rt != "" {
			to += "?return_to=" + url.QueryEscape(rt)
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	if u.a.accessHistory == nil {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/account" {
		http.Redirect(w, r, u.a.base+accountPrefix, http.StatusMovedPermanently)
		return
	}
	if !u.built {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "the account screen is not built (run: cd web/account && npm ci && npm run build)", http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, accountPrefix)
	switch {
	case name == "":
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeFileFS(w, r, u.files, "index.html")
	case strings.HasPrefix(name, "assets/") && path.Clean(name) == name && !strings.Contains(name[len("assets/"):], "/"):
		if _, err := fs.Stat(u.files, name); err != nil {
			http.NotFound(w, r)
			return
		}
		if name == "assets/display-init.js" {
			w.Header().Set("Cache-Control", "public, max-age=300")
		} else {
			// ビルドしたファイルの名前には中身のハッシュが入る
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeFileFS(w, r, u.files, name)
	default:
		http.NotFound(w, r)
	}
}
