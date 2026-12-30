package app

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 本人の画面（ADR 0144）。web/account を imohiyoko-ui でビルドしたものを accountweb に置き、ここで配る。
// 画面は公開 API（/v1/me/…）を同じオリジンから Cookie で呼ぶだけで、ログインと本人の判定は API がする。
//
//	GET /account/             画面（index.html）。認証手段の管理（ADR 0162）はいつもあり、ほかは動いているフィーチャーの分だけ出す
//	GET /account/assets/{f}   ビルドした JS・CSS
//	GET /auth/login?return_to=…  画面がログイン切れ（401）で送る先（imohiyoko-ui の決まり）。ホスト型のログイン画面に回す。
//	                             ログイン中の人にもう一度求めるときは、reason で理由を渡す
//
// ビルドしたファイルはコミットしない。Node でビルドせずに go build したバイナリでは、画面は 503 で「ビルドされていない」と返す。

//go:embed all:accountweb
var accountWebFS embed.FS

const (
	accountPrefix = "/account/"
	authLoginPath = "/auth/login"
)

type accountUI struct {
	a *App
	// index は index.html。nil ならビルドした画面が入っていない。
	index []byte
	// assets は assets/ の直下のファイル（名前 → 中身）。要求のパスでファイルを開かず、起動時に読んだものから選ぶ。
	assets map[string][]byte
}

func newAccountUI(a *App) *accountUI {
	sub, err := fs.Sub(accountWebFS, "accountweb")
	if err != nil {
		panic(err) // 埋め込みの名前の誤り。起動時に必ず気づく
	}
	return loadAccountUI(a, sub)
}

// accountUIBuilt はビルドした本人の画面がバイナリに入っているか。
func accountUIBuilt() bool {
	_, err := fs.Stat(accountWebFS, "accountweb/index.html")
	return err == nil
}

// loadAccountUI はビルドした画面を読む。
func loadAccountUI(a *App, files fs.FS) *accountUI {
	u := &accountUI{a: a, assets: map[string][]byte{}}
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		return u
	}
	u.index = index
	entries, _ := fs.ReadDir(files, "assets")
	for _, e := range entries {
		if e.Type().IsRegular() {
			if b, err := fs.ReadFile(files, "assets/"+e.Name()); err == nil {
				u.assets[e.Name()] = b
			}
		}
	}
	return u
}

// unhashedAsset は、名前に中身のハッシュが入らないファイルかを返す（長くキャッシュさせない）。
// licenses.txt は画面に束ねた依存のライセンス文。
func unhashedAsset(name string) bool {
	return name == "display-init.js" || name == "licenses.txt"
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
		q := url.Values{}
		if rt := safeReturnTo(r.URL.Query().Get("return_to")); rt != "" {
			q.Set("return_to", rt)
		}
		if reason := loginReason(r); reason != "" {
			q.Set("reason", reason)
		}
		to := u.a.base + "/login"
		if len(q) > 0 {
			to += "?" + q.Encode()
		}
		w.Header().Set("Cache-Control", "no-store")
		// #nosec G710 -- 戻り先は safeReturnTo で同じオリジンのパスに限ったもの。送り先は自分のログイン画面
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	if r.URL.Path == "/account" {
		// #nosec G710 -- 送り先は固定のパス（realm の接頭辞は設定から決まる）
		http.Redirect(w, r, u.a.base+accountPrefix, http.StatusMovedPermanently)
		return
	}
	if u.index == nil {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "the account screen is not built (run: cd web/account && npm ci && npm run build)", http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, accountPrefix)
	if name == "" {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(u.index))
		return
	}
	file, ok := strings.CutPrefix(name, "assets/")
	b, found := u.assets[file]
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	if unhashedAsset(file) {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		// ビルドしたファイルの名前には中身のハッシュが入る
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, file, time.Time{}, bytes.NewReader(b))
}
