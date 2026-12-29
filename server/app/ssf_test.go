package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"

	"github.com/imohiyoko/iam/authn/ssf"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/feature"
)

// SSF の送信側・受信側を HTTP で確かめる（ADR 0118）。

func (l *loginEnv) ssfDo(t *testing.T, method, path, bearer string, body any) (int, map[string]any) {
	t.Helper()
	var hdr []string
	if bearer != "" {
		hdr = []string{"Authorization", "Bearer " + bearer}
	}
	w := l.do(t, l.a.PublicHandler(), method, path, body, hdr...)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// setPayload は署名を確かめずに SET のペイロードを読む（送信側の SET の中身の確認用。署名は authn/ssf で確かめる）。
func setPayload(t *testing.T, compact string) map[string]any {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %q", compact)
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSSFOff(t *testing.T) {
	l := featureEnv(t, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	if code, _ := l.ssfDo(t, "GET", wellKnownSSF, "", nil); code != 404 {
		t.Fatalf("configuration while off: %d", code)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/ssf/transmitters", nil); code != 404 || out["error"] != "ssf_receiver_disabled" {
		t.Fatalf("transmitters while off: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/ssf/streams", nil); code != 404 || out["error"] != "ssf_transmitter_disabled" {
		t.Fatalf("streams while off: %d %v", code, out)
	}
	// 前提（resource_indicators・service_accounts）が動いていなければ、送信側の API はどのトークンも受けない。
	l = featureEnv(t, nil, feature.SSFTransmitter)
	if code, _ := l.ssfDo(t, "GET", wellKnownSSF, "", nil); code != 200 {
		t.Fatalf("configuration: %d", code)
	}
	if code, _ := l.ssfDo(t, "GET", ssfStreamsPath, "sat_anything", nil); code != 401 {
		t.Fatalf("streams without prerequisites: %d", code)
	}
}

func TestSSFTransmitter(t *testing.T) {
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.ResourceIndicators, feature.SSFTransmitter)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	res, _ := l.login(t, "pat@example.com")
	uid := res["user_id"].(string)

	code, conf := l.ssfDo(t, "GET", wellKnownSSF, "", nil)
	if code != 200 || conf["issuer"] != testIssuer || conf["configuration_endpoint"] != testIssuer+ssfStreamsPath || conf["jwks_uri"] != testIssuer+oidcKeys {
		t.Fatalf("configuration: %d %v", code, conf)
	}

	// 受信側は、<issuer>/ssf に向けた ssf スコープのトークンで呼ぶ。
	sa, secret := l.serviceAccountSecret(t, owner, "receiver")
	sa2, secret2 := l.serviceAccountSecret(t, owner, "other receiver")
	if code, out := l.admin(t, "/v1/admin/oauth/resources", owner, map[string]any{"uri": testIssuer + "/ssf", "name": "SSF",
		"scopes": []string{"ssf", "other"}, "service_accounts": []string{sa, sa2}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	tokenFor := func(scope string) string {
		code, out := l.token(t, url.Values{"grant_type": {"client_credentials"}, "resource": {testIssuer + "/ssf"}, "scope": {scope}}, sa+":"+secret)
		if code != 200 {
			t.Fatalf("token: %d %v", code, out)
		}
		return out["access_token"].(string)
	}
	tok := tokenFor("ssf")
	if code, _ := l.ssfDo(t, "GET", ssfStreamsPath, "", nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := l.ssfDo(t, "GET", ssfStreamsPath, "bogus", nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	if code, _ := l.ssfDo(t, "GET", ssfStreamsPath, tokenFor("other"), nil); code != 403 {
		t.Fatalf("token without ssf scope: %d", code)
	}
	// 管理 API のトークン（aud が違う）は使えない。
	if code, out := l.token(t, url.Values{"grant_type": {"client_credentials"}}, sa+":"+secret); code == 200 {
		if code, _ := l.ssfDo(t, "GET", ssfStreamsPath, out["access_token"].(string), nil); code != 401 {
			t.Fatalf("admin token: %d", code)
		}
	}

	code, st := l.ssfDo(t, "POST", ssfStreamsPath, tok, map[string]any{"delivery": map[string]any{"method": ssf.DeliveryPollURN},
		"events_requested": []string{ssf.EventAccountDisabled, ssf.EventSessionRevoked, "urn:example:unknown"}})
	if code != 201 {
		t.Fatalf("create stream: %d %v", code, st)
	}
	sid := st["stream_id"].(string)
	if d := st["delivery"].(map[string]any); d["endpoint_url"] != testIssuer+ssfPollPrefix+"/"+sid || st["aud"] != sa {
		t.Fatalf("stream: %v", st)
	}
	if delivered := st["events_delivered"].([]any); len(delivered) != 2 {
		t.Fatalf("events_delivered: %v", delivered)
	}
	if code, out := l.ssfDo(t, "POST", ssfAddSubjectPath, tok, map[string]any{"stream_id": sid,
		"subject": map[string]any{"format": "iss_sub", "iss": testIssuer, "sub": uid}}); code != 200 {
		t.Fatalf("add subject: %d %v", code, out)
	}
	if code, _ := l.ssfDo(t, "POST", ssfAddSubjectPath, tok, map[string]any{"stream_id": sid,
		"subject": map[string]any{"format": "iss_sub", "iss": testIssuer, "sub": "usr_00000000000000000000000000"}}); code != 404 {
		t.Fatalf("unknown subject: %d", code)
	}
	// ほかの受信側は、他人のストリームの検証の上限を使い切れない。
	code, out := l.token(t, url.Values{"grant_type": {"client_credentials"}, "resource": {testIssuer + "/ssf"}, "scope": {"ssf"}}, sa2+":"+secret2)
	if code != 200 {
		t.Fatalf("other token: %d %v", code, out)
	}
	other := out["access_token"].(string)
	for range 6 {
		if code, _ := l.ssfDo(t, "POST", ssfVerifyPath, other, map[string]any{"stream_id": sid}); code != 404 && code != 429 {
			t.Fatalf("other receiver verifies: %d", code)
		}
	}
	if code, out := l.ssfDo(t, "POST", ssfVerifyPath, tok, map[string]any{"stream_id": sid, "state": "abc"}); code != 204 {
		t.Fatalf("verify: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/ssf/streams", nil); code != 200 || len(out["streams"].([]any)) != 1 {
		t.Fatalf("admin streams: %d %v", code, out)
	}

	// 運営者がユーザーを止めると account-disabled を送る。
	l.advance(time.Second)
	if code, out := l.admin(t, "/v1/admin/users/"+uid+"/suspensions", owner, map[string]string{"category": "security_risk", "reason": "takeover"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	code, polled := l.ssfDo(t, "POST", ssfPollPrefix+"/"+sid, tok, map[string]any{"returnImmediately": true})
	if code != 200 {
		t.Fatalf("poll: %d %v", code, polled)
	}
	got := map[string]map[string]any{}
	var acks []string
	for jti, s := range polled["sets"].(map[string]any) {
		p := setPayload(t, s.(string))
		if p["iss"] != testIssuer || p["aud"] != sa || p["jti"] != jti {
			t.Fatalf("SET claims: %v", p)
		}
		for ev, body := range p["events"].(map[string]any) {
			got[ev] = body.(map[string]any)
			got[ev]["sub_id"] = p["sub_id"]
		}
		acks = append(acks, jti)
	}
	if v := got[ssf.EventVerification]; v == nil || v["state"] != "abc" {
		t.Fatalf("verification: %v", got)
	}
	ad := got[ssf.EventAccountDisabled]
	if ad == nil || ad["reason"] != "hijacking" || ad["sub_id"].(map[string]any)["sub"] != uid {
		t.Fatalf("account-disabled: %v", got)
	}
	if code, out := l.ssfDo(t, "POST", ssfPollPrefix+"/"+sid, tok, map[string]any{"ack": acks}); code != 200 || len(out["sets"].(map[string]any)) != 0 {
		t.Fatalf("poll after ack: %d %v", code, out)
	}
	if code, out := l.ssfDo(t, "POST", ssfStatusPath, tok, map[string]any{"stream_id": sid, "status": "paused"}); code != 200 || out["status"] != "paused" {
		t.Fatalf("status: %d %v", code, out)
	}
	if code, _ := l.ssfDo(t, "DELETE", ssfStreamsPath+"?stream_id="+sid, tok, nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := l.ssfDo(t, "GET", ssfStreamsPath+"?stream_id="+sid, tok, nil); code != 404 {
		t.Fatalf("get after delete: %d", code)
	}
}

func TestSSFReceiver(t *testing.T) {
	l := featureEnv(t, nil, feature.SSFReceiver)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "sam@example.com")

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
	const iss, aud = "https://signals.example.net", testIssuer + "/ssf/receiver"

	_, support := l.operator(t, "help@example.com", role.RealmSupport)
	body := map[string]any{"name": "Idp", "issuer": iss, "jwks": json.RawMessage(jwks), "audience": []string{aud},
		"allowed_actions": []string{"revoke_sessions"}}
	if code, _ := l.admin(t, "/v1/admin/ssf/transmitters", support, body); code != 403 {
		t.Fatalf("support creates: %d", code)
	}
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", owner, map[string]any{"name": "x", "issuer": iss, "audience": []string{aud}}); code != 400 ||
		out["error"] != "invalid_transmitter" {
		t.Fatalf("no keys: %d %v", code, out)
	}
	// ssf:manage だけの独自のロールは、自分ではできない動作を送信側に許せない。
	code, custom := l.admin(t, "/v1/admin/roles", owner, map[string]any{"name": "ssf-only", "permissions": []string{role.PermSSFManage}})
	if code != 201 {
		t.Fatalf("role: %d %v", code, custom)
	}
	if code, out := l.admin(t, "/v1/admin/role-bindings", owner, map[string]any{"role": custom["id"], "principal_type": "user", "principal_id": l.userID(t, "help@example.com")}); code != 201 {
		t.Fatalf("bind: %d %v", code, out)
	}
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", support, body); code != 403 {
		t.Fatalf("allowed actions beyond the caller: %d %v", code, out)
	}
	code, tr := l.admin(t, "/v1/admin/ssf/transmitters", owner, body)
	if code != 201 || tr["push_token"] == nil || tr["push_endpoint"] != testIssuer+ssfReceiverPrefix+tr["id"].(string) {
		t.Fatalf("create transmitter: %d %v", code, tr)
	}
	push := tr["push_token"].(string)
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/ssf/transmitters/"+tr["id"].(string), nil); code != 200 || out["push_token"] != nil {
		t.Fatalf("get transmitter: %d %v", code, out)
	}

	sign := func(jti, audience string) []byte {
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": audience, "iat": l.a.deps.Clock.Now().Unix(), "jti": jti,
			"sub_id": map[string]any{"format": "email", "email": "sam@example.com"},
			"events": map[string]any{ssf.EventSessionRevoked: map[string]any{"event_timestamp": l.a.deps.Clock.Now().Unix()}}})
		h := jws.NewHeaders()
		_ = h.Set(jws.TypeKey, ssf.SETType)
		b, err := jws.Sign(claims, jws.WithKey(jwa.ES256(), sk, jws.WithProtectedHeaders(h)))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	send := func(b []byte, token string) (int, map[string]any) {
		r := httptest.NewRequest("POST", tr["push_endpoint"].(string)[len(testIssuer):], strings.NewReader(string(b)))
		r.Header.Set("Content-Type", "application/secevent+jwt")
		r.Header.Set("Accept", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		l.a.PublicHandler().ServeHTTP(w, r)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	if code, out := send(sign("a", aud), ""); code != 401 || out["err"] != "authentication_failed" {
		t.Fatalf("no token: %d %v", code, out)
	}
	if code, out := send(sign("b", "https://other.example.com"), push); code != 400 || out["err"] != "invalid_audience" {
		t.Fatalf("wrong aud: %d %v", code, out)
	}
	if status, _ := l.me(t, cookie); status != 200 {
		t.Fatalf("session before signal: %d", status)
	}
	if code, out := send(sign("c", aud), push); code != 202 {
		t.Fatalf("push: %d %v", code, out)
	}
	if status, _ := l.me(t, cookie); status != 401 {
		t.Fatalf("session after session-revoked: %d", status)
	}
	if code, _ := send(sign("c", aud), push); code != 202 {
		t.Fatalf("replay: %d", code)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/audit-logs?type="+ssf.AuditSignalReceived, nil); code == 200 {
		if logs, _ := out["events"].([]any); logs != nil && len(logs) != 1 {
			t.Fatalf("signal audit: %v", out)
		}
	}
	if code, _ := l.adminDo(t, "POST", owner, "/v1/admin/ssf/transmitters/"+tr["id"].(string)+":delete", nil); code != 204 {
		t.Fatalf("delete transmitter: %d", code)
	}
	if code, _ := send(sign("d", aud), push); code != 401 {
		t.Fatalf("push after delete: %d", code)
	}
}

// iam でログインした人を iam の sub（公開 ID）で指す risk-level-change は、その人のセッションに点数を入れる（ADR 0147 の追記）。
// MDM の管理者の振る舞いの検知が送る形。点数を入れるだけで、セッションは止めない。
func TestSSFReceiverRiskForOwnSubject(t *testing.T) {
	l := featureEnv(t, nil, feature.SSFReceiver)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	res, cookie := l.login(t, "sam@example.com")
	userID := res["user_id"].(string)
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
		"audience": []string{aud}, "allowed_actions": []string{"set_risk"}, "risk_type": "usage.anomaly"})
	if code != 201 {
		t.Fatalf("create transmitter: %d %v", code, tr)
	}
	send := func(jti, subIss, level string) {
		t.Helper()
		claims, _ := json.Marshal(map[string]any{"iss": iss, "aud": aud, "iat": l.a.deps.Clock.Now().Unix(), "jti": jti,
			"sub_id": map[string]any{"format": "iss_sub", "iss": subIss, "sub": userID},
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
	risk := func() int { return l.sessionRisks(t, userID)[0]["usage.anomaly"] }
	send("other", "https://other-idp.example", "HIGH") // ほかの IdP の sub は結び付けない
	if got := risk(); got != 0 {
		t.Fatalf("risk from a foreign issuer: %d", got)
	}
	send("high", testIssuer, "HIGH")
	if got := risk(); got != 80 {
		t.Fatalf("risk after HIGH: %d", got)
	}
	if status, _ := l.me(t, cookie); status != 200 {
		t.Fatalf("set_risk should not end the session: %d", status)
	}
	send("low", testIssuer, "LOW")
	if got := risk(); got != 0 {
		t.Fatalf("risk after LOW: %d", got)
	}
}

// iam の JWKS（ES256 のほかに ML-DSA の AKP の鍵が載る）を、別の iam の受信側にそのまま登録できる（iam どうしの SSF）。
// 使えない種類の鍵は外し、使える鍵が1つも無ければ受けない。
func TestSSFReceiverAcceptsIAMJWKS(t *testing.T) {
	l := featureEnv(t, nil, feature.SSFReceiver)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	w := l.do(t, l.a.PublicHandler(), "GET", oidcKeys, nil)
	if w.Code != 200 {
		t.Fatalf("keys: %d", w.Code)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	var akp []map[string]any
	for _, k := range set.Keys {
		if k["kty"] == "AKP" {
			akp = append(akp, k)
		}
	}
	if len(akp) == 0 || len(akp) == len(set.Keys) {
		t.Fatalf("want a JWKS with both AKP and other keys: %s", w.Body)
	}
	body := func(name string, jwks []byte) map[string]any {
		return map[string]any{"name": name, "issuer": "https://" + name + ".example.net", "jwks": json.RawMessage(jwks),
			"audience": []string{testIssuer + "/ssf/receiver"}, "allowed_actions": []string{"revoke_sessions"}}
	}
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", owner, body("corp-id", w.Body.Bytes())); code != 201 {
		t.Fatalf("iam JWKS: %d %v", code, out)
	}
	only, _ := json.Marshal(map[string]any{"keys": akp})
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", owner, body("akp-only", only)); code != 400 || out["error"] != "invalid_transmitter" {
		t.Fatalf("AKP only: %d %v", code, out)
	}
	sym, _ := json.Marshal(map[string]any{"keys": append([]map[string]any{{"kty": "oct", "k": "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}}, set.Keys...)})
	if code, out := l.admin(t, "/v1/admin/ssf/transmitters", owner, body("with-oct", sym)); code != 400 || out["error"] != "invalid_transmitter" {
		t.Fatalf("symmetric key: %d %v", code, out)
	}
}

// default_subjects を ALL にしたストリームは、対象に足していない人のイベントも送る（iam の拡張。従業員を1人ずつ足し忘れても
// 退職の知らせが届くように）。NONE に戻せば足した対象だけ。
func TestSSFStreamAllSubjects(t *testing.T) {
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.ResourceIndicators, feature.SSFTransmitter)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	res, _ := l.login(t, "pat@example.com")
	uid := res["user_id"].(string)
	res, _ = l.login(t, "sam@example.com")
	sam := res["user_id"].(string)
	sa, secret := l.serviceAccountSecret(t, owner, "receiver")
	if code, out := l.admin(t, "/v1/admin/oauth/resources", owner, map[string]any{"uri": testIssuer + "/ssf", "name": "SSF",
		"scopes": []string{"ssf"}, "service_accounts": []string{sa}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	code, out := l.token(t, url.Values{"grant_type": {"client_credentials"}, "resource": {testIssuer + "/ssf"}, "scope": {"ssf"}}, sa+":"+secret)
	if code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	tok := out["access_token"].(string)
	stream := map[string]any{"delivery": map[string]any{"method": ssf.DeliveryPollURN}, "events_requested": []string{ssf.EventAccountDisabled}}
	stream["default_subjects"] = "SOME"
	if code, out := l.ssfDo(t, "POST", ssfStreamsPath, tok, stream); code != 400 {
		t.Fatalf("bad default_subjects: %d %v", code, out)
	}
	stream["default_subjects"] = "ALL"
	code, st := l.ssfDo(t, "POST", ssfStreamsPath, tok, stream)
	if code != 201 || st["default_subjects"] != "ALL" {
		t.Fatalf("create stream: %d %v", code, st)
	}
	sid := st["stream_id"].(string)
	if code, got := l.ssfDo(t, "GET", ssfStreamsPath+"?stream_id="+sid, tok, nil); code != 200 || got["default_subjects"] != "ALL" {
		t.Fatalf("get stream: %d %v", code, got)
	}
	suspend := func(user string) {
		t.Helper()
		l.advance(time.Second)
		if code, out := l.admin(t, "/v1/admin/users/"+user+"/suspensions", owner, map[string]string{"category": "tos_violation", "reason": "left"}); code != 201 {
			t.Fatalf("suspend: %d %v", code, out)
		}
	}
	poll := func() []string {
		t.Helper()
		code, polled := l.ssfDo(t, "POST", ssfPollPrefix+"/"+sid, tok, map[string]any{"returnImmediately": true})
		if code != 200 {
			t.Fatalf("poll: %d %v", code, polled)
		}
		var subs, acks []string
		for jti, s := range polled["sets"].(map[string]any) {
			p := setPayload(t, s.(string))
			if _, ok := p["events"].(map[string]any)[ssf.EventAccountDisabled]; ok {
				subs = append(subs, p["sub_id"].(map[string]any)["sub"].(string))
			}
			acks = append(acks, jti)
		}
		if len(acks) > 0 {
			l.ssfDo(t, "POST", ssfPollPrefix+"/"+sid, tok, map[string]any{"ack": acks, "returnImmediately": true})
		}
		return subs
	}
	suspend(uid)
	if got := poll(); len(got) != 1 || got[0] != uid {
		t.Fatalf("ALL: account-disabled for %v, want %s", got, uid)
	}
	if code, got := l.ssfDo(t, "PATCH", ssfStreamsPath, tok, map[string]any{"stream_id": sid, "default_subjects": "NONE"}); code != 200 || got["default_subjects"] != "NONE" {
		t.Fatalf("set NONE: %d %v", code, got)
	}
	suspend(sam)
	if got := poll(); len(got) != 0 {
		t.Fatalf("NONE: account-disabled for %v", got)
	}
}
