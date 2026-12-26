package app

import (
	"context"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/adapters/geoip/static"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// 本人に見せるアクセス履歴（ADR 0132）を HTTP で確かめる。

const historyGeo = `198.51.100.0/24,JP,64500,35.68,139.76,JP-13,Example Net
198.51.100.128/25,JP,64510,34.69,135.50,JP-27,Kansai Net
203.0.113.0/24,US,64501,40.71,-74.00,US-NY,Other ISP
`

func newHistoryEnv(t *testing.T, extra []string, edit func(*config.Config)) *loginEnv {
	t.Helper()
	geo, err := static.Parse(strings.NewReader(historyGeo))
	if err != nil {
		t.Fatal(err)
	}
	return newProtectEnv(t, append([]string{feature.AccessHistory}, extra...), edit, func(d *Deps) { d.GeoIP = geo })
}

func (l *loginEnv) flushHistory(t *testing.T) {
	t.Helper()
	if _, err := l.a.accessHistory.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// ログインと普段と違う使われ方が、地域・回線・ブラウザ・系列・端末付きで本人の履歴に出る。ほかの人の履歴は見えない。
func TestAccessHistoryHTTP(t *testing.T) {
	l := newHistoryEnv(t, []string{feature.DeviceRecognition, feature.SessionBinding}, nil)
	jar := ""
	l.device = &jar
	l.ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	l.hdr = []string{"X-Forwarded-For", "198.51.100.10"}
	res, cookie := l.login(t, "pat@example.com")
	if code, _ := l.meDo(t, "GET", cookie, "/v1/me", nil); code != 200 {
		t.Fatalf("me: %d", code)
	}
	// 同じセッションが別の国から使われる（session_binding の兆候）。
	l.hdr = []string{"X-Forwarded-For", "203.0.113.20"}
	if code, _ := l.meDo(t, "GET", cookie, "/v1/me", nil); code != 200 {
		t.Fatalf("me from abroad: %d", code)
	}
	l.flushHistory(t)

	code, out := l.meDo(t, "GET", cookie, "/v1/me/access-history?kind=login", nil)
	es, _ := out["entries"].([]any)
	if code != 200 || len(es) != 1 {
		t.Fatalf("history: %d %v", code, out)
	}
	login := es[0].(map[string]any)
	if login["kind"] != "login" || login["network"] != "198.51.100.0/24" || login["browser"] != "Chrome on Windows" ||
		login["country"] != "JP" || login["region"] != "JP-13" || login["asn_org"] != "Example Net" || login["asn"] != float64(64500) ||
		login["proxy"] != false || login["unusual"] != false {
		t.Fatalf("login = %v", login)
	}
	sid, _ := login["sid"].(string)
	dev, _ := login["device_id"].(string)
	if !strings.HasPrefix(sid, "ses_") || !strings.HasPrefix(dev, "dev_") {
		t.Fatalf("sid %q, device_id %q", sid, dev)
	}
	if _, out := l.meDo(t, "GET", cookie, "/v1/me/devices", nil); out["devices"].([]any)[0].(map[string]any)["id"] != dev {
		t.Fatalf("device_id does not match /v1/me/devices: %v", out)
	}
	_, out = l.meDo(t, "GET", cookie, "/v1/me/access-history?unusual=true", nil)
	odd, _ := out["entries"].([]any)
	if len(odd) == 0 {
		t.Fatalf("no unusual entries: %v", out)
	}
	for _, x := range odd {
		e := x.(map[string]any)
		if e["kind"] != "anomaly" || e["unusual"] != true || e["sid"] != sid || e["country"] != "US" || e["signal"] == nil {
			t.Fatalf("anomaly = %v", e)
		}
	}
	// ページ送り。
	_, first := l.meDo(t, "GET", cookie, "/v1/me/access-history?limit=1", nil)
	next, _ := first["next_cursor"].(string)
	if len(first["entries"].([]any)) != 1 || next == "" {
		t.Fatalf("page 1 = %v", first)
	}
	if code, more := l.meDo(t, "GET", cookie, "/v1/me/access-history?limit=1&after="+next, nil); code != 200 || len(more["entries"].([]any)) != 1 {
		t.Fatalf("page 2: %d %v", code, more)
	}
	for _, q := range []string{"limit=0", "limit=201", "after=x", "kind=page", "since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z"} {
		if code, _ := l.meDo(t, "GET", cookie, "/v1/me/access-history?"+q, nil); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
	// ほかの人には見えない。場所は切り詰める前の IP で引く（/24 より細かい GeoIP の行）。
	l.hdr = []string{"X-Forwarded-For", "198.51.100.200"}
	_, other := l.login(t, "sam@example.com")
	l.flushHistory(t)
	_, mine := l.meDo(t, "GET", other, "/v1/me/access-history?kind=login", nil)
	if es := mine["entries"].([]any); len(es) != 1 || es[0].(map[string]any)["region"] != "JP-27" ||
		es[0].(map[string]any)["network"] != "198.51.100.0/24" {
		t.Fatalf("other's login = %v", mine)
	}
	if code, _ := l.meDo(t, "GET", other, "/v1/me/access-history?after="+next, nil); code != 400 {
		t.Errorf("other's cursor: %d", code)
	}
	_, out = l.meDo(t, "GET", other, "/v1/me/access-history", nil)
	for _, x := range out["entries"].([]any) {
		if x.(map[string]any)["sid"] == sid {
			t.Fatalf("other user sees %v", x)
		}
	}
	if code, _ := l.meDo(t, "GET", "", "/v1/me/access-history", nil); code != 401 {
		t.Errorf("anonymous: %d", code)
	}
	_ = res
}

// フィーチャーが止まっていれば 404。
func TestAccessHistoryOff(t *testing.T) {
	l := newProtectEnv(t, nil, nil, nil)
	_, cookie := l.login(t, "pat@example.com")
	if code, _ := l.meDo(t, "GET", cookie, "/v1/me/access-history", nil); code != 404 {
		t.Fatalf("off: %d", code)
	}
	if l.a.accessHistory != nil {
		t.Fatal("service exists while the feature is off")
	}
}
