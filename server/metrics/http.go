package metrics

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type routeKey struct{}

// route は要求に合った経路の型。要求を処理する goroutine だけが書く。
type route struct{ name string }

// routeOther は経路の型を知らせなかった要求、routeUnmatched はどの経路にも合わなかった要求。
const (
	routeOther     = "other"
	routeUnmatched = "unmatched"
)

// Counting は ctx の要求を数えているかを返す（数えていなければ経路の型を調べなくてよい）。
func Counting(ctx context.Context) bool { return ctx.Value(routeKey{}) != nil }

// SetRoute は要求の経路の型（"/v1/me/sessions/{id}" のような、登録したパターン）を知らせる。要求のパスそのものは渡さない。
// 先頭のメソッドは取り除く。後から呼んだものが残る。
func SetRoute(ctx context.Context, pattern string) {
	r, ok := ctx.Value(routeKey{}).(*route)
	if !ok {
		return
	}
	if _, p, ok := strings.Cut(pattern, " "); ok {
		pattern = p
	}
	if pattern == "" || pattern == "/" {
		pattern = routeUnmatched
	}
	r.name = pattern
}

// HTTP は next への要求を数える。m が nil なら next をそのまま返す。
func (m *Metrics) HTTP(listener string, next http.Handler) http.Handler {
	if m == nil {
		return next
	}
	inFlight := m.httpInFlight.WithLabelValues(listener)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt := &route{name: routeOther}
		sw := &statusWriter{ResponseWriter: w}
		start, finished := time.Now(), false
		inFlight.Inc()
		defer func() {
			inFlight.Dec()
			status := sw.status
			switch {
			case !finished:
				status = http.StatusInternalServerError // panic（net/http が接続を閉じる）
			case status == 0:
				status = http.StatusOK
			}
			method := methodLabel(r.Method)
			m.httpRequests.WithLabelValues(listener, rt.name, method, strconv.Itoa(status)).Inc()
			m.httpDuration.WithLabelValues(listener, rt.name, method).Observe(time.Since(start).Seconds())
		}()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), routeKey{}, rt)))
		finished = true
	})
}

// methodLabel は知っているメソッドだけを返す（クライアントが決める文字列なので）。
func methodLabel(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return m
	}
	return "other"
}

// statusWriter は応答のステータスを覚える。
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	if w.status == 0 && status >= 200 { // 1xx は途中の応答
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

// Unwrap は http.ResponseController が元の ResponseWriter を使えるようにする。
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
