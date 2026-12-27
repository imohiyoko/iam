package app

import (
	"bytes"
	"embed"
	"net/http"
	"path"
	"time"
)

// 運営者の画面の入り口のファイル（ADR 0145）。ログインと中継の道は console.go。

//go:embed consoleweb
var consoleWebFS embed.FS

var consoleTypes = map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8"}

// serveConsoleFile は consoleweb の直下のファイルを配る。知らない名前は 404（要求のパスでファイルを探さない）。
func serveConsoleFile(w http.ResponseWriter, r *http.Request, name string) {
	typ, ok := consoleTypes[path.Ext(name)]
	if !ok || path.Base(name) != name {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	b, err := consoleWebFS.ReadFile("consoleweb/" + name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Security-Policy", hostedCSP)
	w.Header().Set("Content-Type", typ)
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(b))
}
