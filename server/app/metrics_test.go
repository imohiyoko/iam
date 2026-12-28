package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/server/metrics"
	"github.com/imohiyoko/iam/shared/port"
)

type downEphemeral struct{ port.EphemeralStore }

func (downEphemeral) Incr(context.Context, string, time.Duration) (int64, error) {
	return 0, errors.New("connection refused")
}

// 要求は登録した経路の型で数える。認証やレートリミットで、経路のハンドラに届く前に断ったものも同じ（ADR 0154）。
func TestMetricsRoutes(t *testing.T) {
	l := newLoginEnvDeps(t, func(c *config.Config) {
		c.Server.MetricsAddr, c.Server.PublicURL = "127.0.0.1:0", "http://localhost:8080"
	}, nil, func(d *Deps) { d.Ephemeral = downEphemeral{d.Ephemeral} })
	pub, adm := l.a.PublicHandler(), l.a.AdminHandler()
	l.do(t, pub, "POST", "/v1/login/email:start", map[string]string{"email": "a@example.com"})
	l.do(t, pub, "POST", "/v1/me/sessions/ses_private:revoke", nil)
	l.do(t, pub, "GET", "/no/such/private", nil)
	l.do(t, pub, "GET", "/login", nil)
	l.do(t, pub, "OPTIONS", "/oauth2/token", nil, "Origin", "https://app.example.com", "Access-Control-Request-Method", "POST")
	l.do(t, adm, "POST", "/v1/admin/users/usr_private/credentials:revoke-all", map[string]any{})

	w := httptest.NewRecorder()
	l.a.metrics.Handler().ServeHTTP(w, httptest.NewRequest("GET", metrics.Path, nil))
	out := w.Body.String()
	for _, want := range []string{
		`{code="500",listener="public",method="POST",route="/v1/login/email:start"} 1`,
		`{code="401",listener="public",method="POST",route="/v1/me/sessions/{id}:revoke"} 1`,
		`{code="404",listener="public",method="GET",route="unmatched"} 1`,
		`{code="200",listener="public",method="GET",route="/login"} 1`,
		`{code="204",listener="public",method="OPTIONS",route="/oauth2/token"} 1`,
		`{code="401",listener="admin",method="POST",route="/v1/admin/users/{id}/credentials:revoke-all"} 1`,
	} {
		if !strings.Contains(out, "iam_http_requests_total"+want+"\n") {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "private") || strings.Contains(out, `route="other"`) {
		t.Error("a request path leaked, or a route has no name")
	}
	if t.Failed() {
		for line := range strings.Lines(out) {
			if strings.HasPrefix(line, "iam_http_requests_total") {
				t.Log(line)
			}
		}
	}
}

func TestMetricsAreOffByDefault(t *testing.T) {
	if l := newLoginEnvWith(t, nil, nil); l.a.metrics != nil {
		t.Fatal("metrics are collected without server.metrics_addr")
	}
}
