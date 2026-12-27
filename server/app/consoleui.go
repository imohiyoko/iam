package app

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/imohiyoko/iam/server/console"
)

// 運営者の画面のファイル（ADR 0144、0145）。web/console を imohiyoko-ui でビルドしたものを consoleweb に置き、ここで配る。
// ログインと中継の道は console.go。ビルドしたファイルはコミットしない。Node でビルドせずに go build したバイナリでは、
// 画面は 503 で「ビルドされていない」と返す（ログインと /console/api は動く）。

//go:embed all:consoleweb
var consoleWebFS embed.FS

// consoleFiles は起動時に読んだ画面のファイル。index が nil ならビルドした画面が入っていない。
type consoleFiles struct {
	index  []byte
	assets map[string][]byte
}

func loadConsoleFiles(files fs.FS) consoleFiles {
	u := loadAccountUI(nil, files) // 読み方は本人の画面と同じ
	return consoleFiles{index: u.index, assets: u.assets}
}

func newConsoleFiles() consoleFiles {
	sub, err := fs.Sub(consoleWebFS, "consoleweb")
	if err != nil {
		panic(err) // 埋め込みの名前の誤り。起動時に必ず気づく
	}
	return loadConsoleFiles(sub)
}

// serve は /console/ と /console/assets/{f} を配る。知らない名前は 404（要求のパスでファイルを探さない）。
func (f consoleFiles) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", hostedCSP)
	if f.index == nil {
		http.Error(w, "the admin console is not built (run: cd web/console && npm ci && npm run build)", http.StatusServiceUnavailable)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, console.Prefix+"/")
	if name == "" {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(f.index))
		return
	}
	file, ok := strings.CutPrefix(name, "assets/")
	b, found := f.assets[file]
	if !ok || !found {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	if file == "display-init.js" {
		w.Header().Set("Cache-Control", "public, max-age=300")
	} else {
		// ビルドしたファイルの名前には中身のハッシュが入る
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	http.ServeContent(w, r, file, time.Time{}, bytes.NewReader(b))
}
