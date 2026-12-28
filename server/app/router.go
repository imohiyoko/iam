package app

import (
	"net/http"
	"strings"

	"github.com/imohiyoko/iam/server/metrics"
)

// colonMux は `/v1/me/sessions/{id}:revoke` のような、最後の区切りに動詞を付けたパス（design.md 4.13）を
// http.ServeMux で扱う。ServeMux の `{id}` は区切り全体にしか一致しないため、登録時のパターンと
// リクエストのパスの両方で `{id}:verb` を `{id}/:verb` に置き換える。
// ID（UUIDv7 の Crockford Base32）に `:` は含まれない。
type colonMux struct{ *http.ServeMux }

func newColonMux() colonMux { return colonMux{http.NewServeMux()} }

func (m colonMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.ServeMux.HandleFunc(splitVerb(pattern), h)
}

func (m colonMux) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.ServeMux.ServeHTTP(w, m.split(r))
}

// split はリクエストのパスを登録したパターンの形（splitVerb）にする。
func (m colonMux) split(r *http.Request) *http.Request {
	p := splitVerb(r.URL.Path)
	if p == r.URL.Path {
		return r
	}
	r2 := r.Clone(r.Context())
	r2.URL.Path, r2.URL.RawPath = p, ""
	return r2
}

// named は、h（m を包んだハンドラ）を呼ぶ前に m の経路の型をメトリクスに知らせる（ADR 0157）。認証やレートリミットなど、
// m に届く前に断った要求も経路ごとに数えるため。
func (m colonMux) named(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if metrics.Counting(r.Context()) {
			nameRoute(m.ServeMux, m.split(r))
		}
		h.ServeHTTP(w, r)
	})
}

// nameRoute は mux が r に選ぶ経路の型をメトリクスに知らせる。
func nameRoute(mux *http.ServeMux, r *http.Request) {
	if metrics.Counting(r.Context()) {
		_, pattern := mux.Handler(r)
		metrics.SetRoute(r.Context(), strings.Replace(pattern, "/:", ":", 1)) // splitVerb の逆
	}
}

// routed は経路の型をメトリクスに知らせてから mux を呼ぶ。
type routed struct{ mux *http.ServeMux }

func (h routed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	nameRoute(h.mux, r)
	h.mux.ServeHTTP(w, r)
}

// splitVerb は最後の区切りの `x:verb` を `x/:verb` にする。
func splitVerb(path string) string {
	i := strings.LastIndexByte(path, '/')
	j := strings.LastIndexByte(path, ':')
	if j <= i+1 || j == len(path)-1 {
		return path
	}
	return path[:j] + "/" + path[j:]
}
