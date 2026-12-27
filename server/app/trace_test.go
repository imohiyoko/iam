package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/imohiyoko/imohiyoko-go/trace"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

const testTrace = "4bf92f3577b34da6a3ce929d0e0e4736"

const testParent = "00-" + testTrace + "-00f067aa0ba902b7-01"

// 管理 API は呼び出し元の trace-id を監査ログとアプリのログに引き継ぎ、それで照会できる。公開 API は既定では引き継がない（ADR 0140）。
func TestTraceInAuditLog(t *testing.T) {
	l := auditEnv(t, feature.OrgAuditLog)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")

	w := l.do(t, l.a.AdminHandler(), "POST", "/v1/admin/groups", map[string]any{"name": "Ops"}, "Authorization", "Bearer "+root, "Traceparent", testParent)
	if w.Code != 201 {
		t.Fatalf("create group: %d %s", w.Code, w.Body)
	}
	created := l.lastAudit(t, "group.created")
	if created.TraceID != testTrace || created.RequestID == "" {
		t.Fatalf("group.created = %+v", created)
	}

	w = l.do(t, l.a.PublicHandler(), "POST", "/v1/me/orgs", map[string]any{"name": "Acme"}, "Cookie", sessionCookie+"="+alice, "Traceparent", testParent)
	if w.Code != 201 {
		t.Fatalf("create org: %d %s", w.Code, w.Body)
	}
	org := l.lastAudit(t, "org.created")
	if org.TraceID == testTrace || len(org.TraceID) != 32 {
		t.Fatalf("the public API took the caller's trace-id: %q", org.TraceID)
	}

	code, out := l.adminDo(t, "GET", root, "/v1/admin/audit-events?trace_id="+testTrace, nil)
	if es := events(out); code != 200 || len(es) != 1 || es[0]["id"] != created.ID || es[0]["trace_id"] != testTrace {
		t.Fatalf("query: %d %v", code, out)
	}
	if f, _ := l.lastAudit(t, EventAuditRead).Details["filter"].(map[string]any); f["trace_id"] != testTrace {
		t.Fatalf("audit.read filter = %v", f)
	}
	code, out = l.meDo(t, "GET", alice, "/v1/me/orgs/"+org.OrgID+"/audit-events?trace_id="+org.TraceID, nil)
	if es := events(out); code != 200 || len(es) == 0 || es[0]["trace_id"] != org.TraceID {
		t.Fatalf("org query: %d %v", code, out)
	}
	if code, out = l.meDo(t, "GET", alice, "/v1/me/orgs/"+org.OrgID+"/audit-events?trace_id="+testTrace, nil); code != 200 || len(events(out)) != 0 {
		t.Fatalf("the org sees another scope's events: %d %v", code, out)
	}

	// 形の誤りはアプリのログに、同じ trace-id と request-id で出る。
	w = l.do(t, l.a.AdminHandler(), "GET", "/v1/admin/audit-events?limit=x", nil, "Authorization", "Bearer "+root, "Traceparent", testParent)
	if logs := l.e.logs.String(); w.Code != 400 || !strings.Contains(logs, `"trace_id":"`+testTrace+`","request_id":"`+w.Header().Get("X-Request-Id")+`"`) {
		t.Fatalf("bad request: %d %s", w.Code, logs)
	}
}

// 設定すれば公開 API も引き継ぎ、ログアウトから Back-Channel Logout と通知まで同じ trace-id が続く。
func TestTracePropagates(t *testing.T) {
	l := newLoginEnvWith(t, func(c *config.Config) {
		withIssuer(c)
		c.Server.AcceptTraceparent = true
	}, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		id, _ := trace.Parse(r.Header.Get(trace.Header))
		got = append(got, id)
	}))
	defer srv.Close()
	p := l.registerRP(t, owner, map[string]any{"token_endpoint_auth_method": "client_secret", "backchannel_logout_uri": srv.URL + "/bcl"})
	_, cookie := l.login(t, "alice@example.com")
	p.exchange(t, p.code(t, l.oidcDo(t, "GET", p.authorizeURL(nil), nil, cookie)), nil)
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/logout", nil, "Cookie", sessionCookie+"="+cookie, "Traceparent", testParent); w.Code != 204 {
		t.Fatalf("logout: %d %s", w.Code, w.Body)
	}
	if e := l.lastAudit(t, "session.ended"); e.TraceID != testTrace {
		t.Fatalf("session.ended trace = %q", e.TraceID)
	}
	l.flushLogout(t)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != testTrace {
		t.Fatalf("backchannel logout traces = %q", got)
	}

	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/login/email:start", map[string]string{"email": "alice@example.com"}, "Traceparent", testParent); w.Code >= 300 {
		t.Fatalf("email start: %d %s", w.Code, w.Body)
	}
	if _, err := l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	var n port.Notification = l.notes.last(t)
	if n.TraceID != testTrace {
		t.Fatalf("notification = %+v", n)
	}
}
