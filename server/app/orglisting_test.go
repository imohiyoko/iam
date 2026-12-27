package app

import (
	"net/http"
	"net/url"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// orgs は連携先として、本人のトークンで入れる Org の一覧を読み、ID から名前への対応を返す。
func (p *rp) orgs(t *testing.T, token string) map[string]string {
	t.Helper()
	code, out := p.post(t, oidcOrgs, url.Values{"token": {token}})
	if code != 200 {
		t.Fatalf("orgs: %d %v", code, out)
	}
	got := map[string]string{}
	for _, x := range out["orgs"].([]any) {
		o := x.(map[string]any)
		name, _ := o["name"].(string)
		got[o["id"].(string)] = o["kind"].(string) + ":" + name
	}
	return got
}

// TestOrgListing は、許した連携先が本人の入れる Org の ID と名前を得て、入れなくなった Org が次の呼び出しから消えること（ADR 0143）。
func TestOrgListing(t *testing.T) {
	l := featureEnv(t, nil, feature.Org, feature.ResourceIndicators, feature.TokenExchange)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	p := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret", "org_listing": true})
	other := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret", "org_listing": true})
	plain := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	if code, out := l.admin(t, "/v1/admin/oauth/resources", root, map[string]any{"uri": ordersAPI, "name": "Orders", "scopes": []string{"orders:read"},
		"clients": []string{p.clientID}}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	_, boss := l.login(t, "boss@example.com")
	acme, beta, gamma, delta := l.sharedOrg(t, boss, "Acme"), l.sharedOrg(t, boss, "Beta"), l.sharedOrg(t, boss, "Gamma"), l.sharedOrg(t, boss, "Delta")
	l.sharedOrg(t, boss, "Foreign")
	var sam string
	for _, o := range []string{acme, beta, gamma, delta} {
		sam = l.join(t, boss, o, "sam@example.com", "member")
	}
	if l.activeOrgPublic(t, sam) != acme {
		_, _, sam = l.post(t, sam, "/v1/me/orgs/"+acme+":switch", nil)
	}
	token := func(p *rp, extra url.Values) string {
		t.Helper()
		st, tok := p.exchange(t, p.code(t, l.oidcDo(t, "GET", p.authorizeURL(extra), nil, sam)), nil)
		if st != 200 {
			t.Fatalf("token: %d %v", st, tok)
		}
		return tok["access_token"].(string)
	}
	tok, bound := token(p, nil), token(p, url.Values{"resource": {ordersAPI}, "scope": {"openid orders:read"}})
	want := map[string]string{acme: "shared:Acme", beta: "shared:Beta", gamma: "shared:Gamma", delta: "shared:Delta"}
	check := func() {
		t.Helper()
		for name, at := range map[string]string{"plain": tok, "resource": bound} {
			got := p.orgs(t, at)
			for id, v := range got {
				if v == "personal:" {
					delete(got, id)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s token: %v, want %v", name, got, want)
			}
		}
	}
	check()

	// 許していない連携先、ほかの連携先のトークン、使えないトークン、連携先の認証の誤り。
	refused := func(name string, p *rp, at string, status int, reason string) {
		t.Helper()
		if code, out := p.post(t, oidcOrgs, url.Values{"token": {at}}); code != status || out["error"] != reason || out["orgs"] != nil {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	refused("not allowed", plain, token(plain, nil), 400, "unauthorized_client")
	refused("other client's token", other, tok, 400, "invalid_token")
	refused("unknown token", p, "x", 400, "invalid_token")
	refused("no token", p, "", 400, "invalid_token")
	refused("wrong secret", &rp{l: l, clientID: p.clientID, secret: "wrong"}, tok, 401, "invalid_client")
	refused("no authentication", &rp{l: l, clientID: p.clientID}, tok, 401, "invalid_client")
	if w := l.oidcDo(t, "GET", oidcOrgs, nil, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET: %d", w.Code)
	}
	// 自分で交換したトークンでも読めない。
	if code, out := l.setExchange(t, root, p.clientID, map[string]any{"audiences": []string{"https://api.example.com"}}); code != 200 {
		t.Fatalf("exchange policy: %d %v", code, out)
	}
	refused("exchanged token", p, p.delegate(t, tok, "https://api.example.com"), 400, "invalid_token")

	inDelta := "/v1/me/orgs/" + delta + "/members/" + l.myOrgEntry(t, sam, delta)["membership_id"].(string)
	// Org の停止、所属の停止と終了。
	if code, out := l.admin(t, "/v1/admin/orgs/"+beta+"/suspensions", root, map[string]any{"category": "billing", "reason": "x"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if code, out := l.mePost(t, sam, "/v1/me/orgs/"+gamma+":leave", nil); code != 204 {
		t.Fatalf("leave: %d %v", code, out)
	}
	if code, out := l.mePost(t, boss, inDelta+"/suspensions", map[string]string{"reason": "x"}); code != 201 {
		t.Fatalf("suspend membership: %d %v", code, out)
	}
	delete(want, beta)
	delete(want, gamma)
	delete(want, delta)
	l.advance(l.e.cfg.Security.Session.ValidityMaxDelay.D() + time.Second)
	check()

	// 許可を外せば、発行済みのトークンでもすぐ読めなくなる。
	if code, out := l.adminDo(t, "PUT", root, "/v1/admin/clients/"+p.clientID, map[string]any{"name": "RP", "redirect_uris": []string{p.redirect},
		"token_endpoint_auth_method": "client_secret"}); code != 200 || out["org_listing"] != nil {
		t.Fatalf("update: %d %v", code, out)
	}
	refused("permission removed", p, tok, 400, "unauthorized_client")
}

func TestOrgListingOff(t *testing.T) {
	l := featureEnv(t, func(c *config.Config) { c.Features = &[]string{} })
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	if code, out := l.admin(t, "/v1/admin/clients", root, map[string]any{"name": "RP", "redirect_uris": []string{"https://rp.example.com/cb"},
		"token_endpoint_auth_method": "client_secret", "org_listing": true}); code != 400 || out["error"] != "invalid_client_metadata" {
		t.Fatalf("org_listing while off: %d %v", code, out)
	}
	p := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	if code, _ := p.post(t, oidcOrgs, url.Values{"token": {"x"}}); code != 404 {
		t.Fatalf("orgs while off: %d", code)
	}
}
