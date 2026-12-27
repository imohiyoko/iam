package app

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
)

// サービスアカウントの client credentials を公開の /oauth2/token で受ける（ADR 0146）。

// publicToken は公開の token エンドポイントに client credentials を送る。basic は "id:secret"（空なら付けない）。
func (l *loginEnv) publicToken(t *testing.T, form url.Values, basic string) (int, map[string]any, string) {
	t.Helper()
	var hdr []string
	if basic != "" {
		cid, secret, _ := strings.Cut(basic, ":")
		hdr = []string{"Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(cid)+":"+url.QueryEscape(secret)))}
	}
	w := l.oidcDo(t, "POST", oidcToken, form, "", hdr...)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code == 200 && w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token response is cacheable: %v", w.Header())
	}
	return w.Code, out, w.Body.String()
}

func (l *loginEnv) grantTypesSupported(t *testing.T) []any {
	t.Helper()
	var disc map[string]any
	_ = json.Unmarshal(l.oidcDo(t, "GET", "/.well-known/openid-configuration", nil, "").Body.Bytes(), &disc)
	gt, _ := disc["grant_types_supported"].([]any)
	return gt
}

func TestPublicClientCredentials(t *testing.T) {
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.ResourceIndicators, feature.PublicClientCredentials)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	p := l.registerRP(t, owner, map[string]any{"token_endpoint_auth_method": "client_secret"})
	sa, secret := l.serviceAccountSecret(t, owner, "worker")
	sa2, secret2 := l.serviceAccountSecret(t, owner, "other")
	if code, out := l.admin(t, "/v1/admin/oauth/resources", owner, map[string]any{"uri": ordersAPI, "name": "Orders",
		"scopes": []string{"orders:read", "orders:write"}, "service_accounts": []string{sa}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	const closedAPI = "https://api.example.com/closed"
	if code, out := l.admin(t, "/v1/admin/oauth/resources", owner, map[string]any{"uri": closedAPI, "name": "Closed",
		"scopes": []string{"x"}}); code != 201 {
		t.Fatalf("closed resource: %d %v", code, out)
	}

	// Discovery に client_credentials を載せる。
	if gt := l.grantTypesSupported(t); !slices.Contains(gt, any("client_credentials")) {
		t.Fatalf("grant types: %v", gt)
	}

	// 開いたリソースに向けたトークンを出す。
	code, out, _ := l.publicToken(t, url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}, "scope": {"orders:read"}}, sa+":"+secret)
	if code != 200 || out["token_type"] != "Bearer" || out["scope"] != "orders:read" {
		t.Fatalf("token: %d %v", code, out)
	}
	sat := out["access_token"].(string)
	if in := p.introspect(t, sat); in["active"] != true || !reflect.DeepEqual(in["aud"], []any{ordersAPI}) || in["sub"] != sa {
		t.Fatalf("introspect: %v", in)
	}
	// 公開の側で取ったトークンは管理 API で使えない。
	if code, _ := l.adminDo(t, "GET", sat, "/v1/admin/service-accounts/"+sa, nil); code != 401 {
		t.Fatalf("public token on the admin API: %d", code)
	}

	// resource を省いた要求、開かれていないリソース、許されていないサービスアカウントは invalid_target。
	for name, c := range map[string]struct {
		form  url.Values
		basic string
	}{
		"no resource":         {url.Values{"grant_type": {"client_credentials"}}, sa + ":" + secret},
		"closed resource":     {url.Values{"grant_type": {"client_credentials"}, "resource": {closedAPI}}, sa + ":" + secret},
		"unknown resource":    {url.Values{"grant_type": {"client_credentials"}, "resource": {"https://unknown.example.com/"}}, sa + ":" + secret},
		"account not allowed": {url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}}, sa2 + ":" + secret2},
	} {
		if code, out, _ := l.publicToken(t, c.form, c.basic); code != 400 || out["error"] != "invalid_target" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}

	// 存在しないサービスアカウントと秘密の誤りは、応答で区別できない。
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}}
	c1, _, b1 := l.publicToken(t, form, id.NewExternal(id.ServiceAccount)+":"+secret)
	c2, _, b2 := l.publicToken(t, form, sa+":"+secret+"x")
	c3, _, b3 := l.publicToken(t, url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}, "client_id": {sa},
		"client_secret": {secret2}}, "")
	if c1 != 401 || c1 != c2 || c2 != c3 || b1 != b2 || b2 != b3 {
		t.Fatalf("distinguishable: %d %s / %d %s / %d %s", c1, b1, c2, b2, c3, b3)
	}

	// private_key_jwt：aud は token エンドポイントの URL でもよく、client_id を省けば iss で振り分ける。
	s := newSigner(t, "ES256")
	if code, out := l.admin(t, "/v1/admin/service-accounts/"+sa+"/credentials", owner, map[string]any{"type": "private_key_jwt", "alg": "ES256",
		"public_key": s.jwk}); code != 201 {
		t.Fatalf("key: %d %v", code, out)
	}
	now := l.a.deps.Clock.Now()
	for i, aud := range []string{testIssuer + oidcToken, testIssuer} {
		a := s.assertion(t, sa, aud, "j-"+string(rune('a'+i)), now, time.Minute)
		code, out, _ := l.publicToken(t, url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {a}}, "")
		if code != 200 || out["scope"] != "orders:read orders:write" {
			t.Fatalf("assertion aud %s: %d %v", aud, code, out)
		}
	}

	// 連携先の client credentials は今までどおり受けない。
	if code, out := p.post(t, oidcToken, url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}}); code == 200 {
		t.Fatalf("rp client credentials: %d %v", code, out)
	}
}

func TestPublicClientCredentialsOff(t *testing.T) {
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.ResourceIndicators)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	sa, secret := l.serviceAccountSecret(t, owner, "worker")
	if code, out := l.admin(t, "/v1/admin/oauth/resources", owner, map[string]any{"uri": ordersAPI, "name": "Orders",
		"scopes": []string{"orders:read"}, "service_accounts": []string{sa}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	if gt := l.grantTypesSupported(t); slices.Contains(gt, any("client_credentials")) {
		t.Fatalf("grant types while off: %v", gt)
	}
	if code, out, _ := l.publicToken(t, url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}}, sa+":"+secret); code == 200 {
		t.Fatalf("token while off: %d %v", code, out)
	}
}

// 接続元ごとのレートリミット。ログインの枠とは別に数える。
func TestPublicClientCredentialsRateLimit(t *testing.T) {
	l := featureEnv(t, func(c *config.Config) { c.Security.Login.RateLimit.PerIP = 2 },
		feature.ServiceAccounts, feature.ResourceIndicators, feature.PublicClientCredentials)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	sa, secret := l.serviceAccountSecret(t, owner, "worker")
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {ordersAPI}}
	for range 2 {
		if code, _, _ := l.publicToken(t, form, sa+":"+secret); code == 429 {
			t.Fatal("limited too early")
		}
	}
	if code, _, _ := l.publicToken(t, form, sa+":"+secret); code != 429 {
		t.Fatalf("third request: %d", code)
	}
}
