package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/ssf"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

// riskSender は usage.anomaly に点数を入れる送信側を登録し、iam の sub あての risk-level-change を push する関数を返す。
func (l *loginEnv) riskSender(t *testing.T, owner string, confirm bool) func(jti, sub, level string) {
	t.Helper()
	if code, out := l.adminDo(t, "PUT", owner, "/v1/admin/risk-types/usage.anomaly", map[string]any{"enabled": true}); code != 200 {
		t.Fatalf("risk type: %d %v", code, out)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := jwk.Import[jwk.Key](priv.Public())
	sk, _ := jwk.Import[jwk.Key](priv)
	_ = pub.Set(jwk.KeyIDKey, "k1")
	_ = sk.Set(jwk.KeyIDKey, "k1")
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	jwks, _ := json.Marshal(set)
	const iss, aud = "https://mdm.example.net", "https://dns.example.net"
	code, tr := l.admin(t, "/v1/admin/ssf/transmitters", owner, map[string]any{"name": "mdm", "issuer": iss, "jwks": json.RawMessage(jwks),
		"audience": []string{aud}, "allowed_actions": []string{"set_risk"}, "risk_type": "usage.anomaly", "user_confirmation": confirm})
	if code != 201 || (tr["user_confirmation"] == true) != confirm {
		t.Fatalf("create transmitter: %d %v", code, tr)
	}
	return func(jti, sub, level string) {
		t.Helper()
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": aud, "iat": l.a.deps.Clock.Now().Unix(), "jti": jti,
			"sub_id": map[string]any{"format": "iss_sub", "iss": testIssuer, "sub": sub},
			"events": map[string]any{ssf.EventRiskLevelChange: map[string]any{"principal": "USER", "current_level": level, "risk_reason": "usage.sensitive_breadth"}}})
		h := jws.NewHeaders()
		_ = h.Set(jws.TypeKey, ssf.SETType)
		b, err := jws.Sign(claims, jws.WithKey(jwa.ES256(), sk, jws.WithProtectedHeaders(h)))
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", tr["push_endpoint"].(string)[len(testIssuer):], strings.NewReader(string(b)))
		r.Header.Set("Content-Type", "application/secevent+jwt")
		r.Header.Set("Authorization", "Bearer "+tr["push_token"].(string))
		w := httptest.NewRecorder()
		l.a.PublicHandler().ServeHTTP(w, r)
		if w.Code != 202 {
			t.Fatalf("push: %d %s", w.Code, w.Body)
		}
	}
}

// riskEntries は本人の kind=risk の履歴（新しい順）。
func (l *loginEnv) riskEntries(t *testing.T, cookie string) []map[string]any {
	t.Helper()
	l.flushHistory(t)
	code, out := l.meDo(t, "GET", cookie, "/v1/me/access-history?kind=risk", nil)
	if code != 200 {
		t.Fatalf("history: %d %v", code, out)
	}
	var es []map[string]any
	for _, x := range out["entries"].([]any) {
		es = append(es, x.(map[string]any))
	}
	return es
}

// ほかのサービスから受けた兆候を本人に尋ね、「自分だ」で点数を 0 にする。乗っ取った人が足した認証手段では答えられない（ADR 0150）。
func TestRiskConfirmation(t *testing.T) {
	l := newHistoryEnv(t, []string{feature.SSFReceiver}, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	send := l.riskSender(t, owner, true)
	const email = "pat@example.com"
	res, _ := l.login(t, email) // 新規登録
	userID := res["user_id"].(string)
	l.fake().Advance(8 * 24 * time.Hour)
	_, mine := l.login(t, email)
	risk := func() int { // 本人のセッションの点数の最大
		m := 0
		for _, s := range l.sessionRisks(t, userID) {
			m = max(m, s["usage.anomaly"])
		}
		return m
	}

	send("high-1", userID, "HIGH")
	es := l.riskEntries(t, mine)
	if len(es) != 1 {
		t.Fatalf("risk entries = %v", es)
	}
	sig := es[0]
	if sig["risk_level"] != "HIGH" || sig["risk_type"] != "usage.anomaly" || sig["source"] != "mdm" || sig["unusual"] != true ||
		sig["signal"] != "usage.sensitive_breadth" || sig["answer"] != nil {
		t.Fatalf("signal = %v", sig)
	}
	id := sig["id"].(string)

	// 乗っ取った人が足した認証手段では「自分だ」と答えられない（直近の認証があっても）。
	theirs, _ := l.intruder(t, l.internalID(t, email))
	if code, out := l.bearerDo(t, "POST", theirs, "/v1/me/access-history/"+id+":confirm", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("intruder confirm: %d %v", code, out)
	}
	if got := risk(); got != 80 {
		t.Fatalf("risk after the intruder's confirm: %d", got)
	}
	// 直近の認証が要る。
	l.fake().Advance(time.Hour)
	if code, out := l.meDo(t, "POST", mine, "/v1/me/access-history/"+id+":confirm", nil); code != 401 || out["error"] != codeReauthRequired {
		t.Fatalf("stale confirm: %d %v", code, out)
	}
	_, mine = l.login(t, email)
	if code, out := l.meDo(t, "POST", mine, "/v1/me/access-history/"+id+":confirm", nil); code != 204 {
		t.Fatalf("confirm: %d %v", code, out)
	}
	if got := risk(); got != 0 {
		t.Fatalf("risk after confirm: %v", l.sessionRisks(t, userID))
	}
	if ev := l.lastAudit(t, ssf.AuditRiskConfirmed); ev.Details["entry_id"] != id || ev.Details["risk_level"] != "HIGH" || ev.Details["user_id"] != userID {
		t.Fatalf("audit = %+v", ev)
	}
	es = l.riskEntries(t, mine)
	if len(es) != 2 || es[0]["answer"] != "confirmed" || es[0]["answer_for"] != id || es[0]["unusual"] != false {
		t.Fatalf("answer row = %v", es)
	}
	// 答えは 1 度だけ。答えの行には答えられない。
	for _, p := range []string{id + ":confirm", id + ":deny"} {
		if code, out := l.meDo(t, "POST", mine, "/v1/me/access-history/"+p, nil); code != 409 || out["error"] != "already_answered" {
			t.Fatalf("%s again: %d %v", p, code, out)
		}
	}
	if code, _ := l.meDo(t, "POST", mine, "/v1/me/access-history/"+es[0]["id"].(string)+":deny", nil); code != 404 {
		t.Fatalf("answer to an answer: %d", code)
	}

	// 新しい兆候があれば古い方には答えられない。「自分ではない」は点数をそのままにし、直近の認証は求めない。
	send("high-2", userID, "HIGH")
	send("medium-3", userID, "MEDIUM")
	es = l.riskEntries(t, mine)
	older, newest := es[1]["id"].(string), es[0]["id"].(string)
	if code, out := l.meDo(t, "POST", mine, "/v1/me/access-history/"+older+":confirm", nil); code != 409 || out["error"] != "superseded" {
		t.Fatalf("superseded: %d %v", code, out)
	}
	l.fake().Advance(time.Hour)
	if code, out := l.meDo(t, "POST", mine, "/v1/me/access-history/"+newest+":deny", nil); code != 204 {
		t.Fatalf("deny: %d %v", code, out)
	}
	if got := risk(); got != 50 {
		t.Fatalf("risk after deny: %d", got)
	}
	if ev := l.lastAudit(t, ssf.AuditRiskDenied); ev.Details["entry_id"] != newest || ev.Details["risk_level"] != "MEDIUM" {
		t.Fatalf("deny audit = %+v", ev)
	}

	// 答えられる期間を過ぎれば見つからない。
	send("high-4", userID, "HIGH")
	es = l.riskEntries(t, mine)
	l.fake().Advance(73 * time.Hour)
	_, mine = l.login(t, email)
	if code, _ := l.meDo(t, "POST", mine, "/v1/me/access-history/"+es[0]["id"].(string)+":deny", nil); code != 404 {
		t.Fatalf("expired: %d", code)
	}

	// 始めたばかりの人は、新規登録のときに確かめたメールで答えられる。ほかの人の兆候には答えられない。
	res2, theirCookie := l.login(t, "sam@example.com")
	send("new-user", res2["user_id"].(string), "HIGH")
	es2 := l.riskEntries(t, theirCookie)
	if len(es2) != 1 {
		t.Fatalf("new user's entries = %v", es2)
	}
	if code, _ := l.meDo(t, "POST", mine, "/v1/me/access-history/"+es2[0]["id"].(string)+":confirm", nil); code != 404 {
		t.Fatalf("other's signal: %d", code)
	}
	if code, out := l.meDo(t, "POST", theirCookie, "/v1/me/access-history/"+es2[0]["id"].(string)+":confirm", nil); code != 204 {
		t.Fatalf("new user confirm: %d %v", code, out)
	}
}

// 尋ねない送信側（既定）の兆候は履歴に出さない。user_confirmation は set_risk を許すときだけ。
func TestRiskConfirmationOff(t *testing.T) {
	l := newHistoryEnv(t, []string{feature.SSFReceiver}, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	res, cookie := l.login(t, "pat@example.com")
	send := l.riskSender(t, owner, false)
	send("high", res["user_id"].(string), "HIGH")
	if es := l.riskEntries(t, cookie); len(es) != 0 {
		t.Fatalf("entries without user_confirmation = %v", es)
	}
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", owner, map[string]any{"name": "x", "issuer": "https://x.example", "jwks_uri": "https://x.example/jwks",
		"audience": []string{"a"}, "user_confirmation": true}); code != 400 {
		t.Fatalf("user_confirmation without set_risk: %d %v", code, out)
	}
}
