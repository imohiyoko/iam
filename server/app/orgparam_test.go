package app

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/feature"
)

// orgParamEnv は、sam が 2 つの共有 Org（acme・beta）に所属し、個人 Org を active にしている環境。
type orgParamEnv struct {
	*loginEnv
	p                            *rp
	root, boss, sam              string
	acme, beta, foreign, private string
}

func newOrgParamEnv(t *testing.T) orgParamEnv {
	t.Helper()
	l := featureEnv(t, nil, feature.Org, feature.PAR)
	e := orgParamEnv{loginEnv: l}
	_, e.root = l.operator(t, "root@example.com", role.RealmOwner)
	e.p = l.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	_, e.boss = l.login(t, "boss@example.com")
	e.acme, e.beta, e.foreign = l.sharedOrg(t, e.boss, "Acme"), l.sharedOrg(t, e.boss, "Beta"), l.sharedOrg(t, e.boss, "Foreign")
	e.sam = l.join(t, e.boss, e.acme, "sam@example.com", "member")
	e.sam = l.join(t, e.boss, e.beta, "sam@example.com", "member")
	_, orgs := l.myOrgs(t, e.sam)
	for _, o := range orgs.Orgs {
		if o.Kind == "personal" {
			e.private = o.ID
		}
	}
	if l.activeOrgPublic(t, e.sam) != e.private {
		_, _, e.sam = l.post(t, e.sam, "/v1/me/orgs/"+e.private+":switch", nil)
	}
	return e
}

func (e orgParamEnv) authorize(t *testing.T, cookie string, extra url.Values) *url.URL {
	t.Helper()
	return location(t, e.oidcDo(t, "GET", e.p.authorizeURL(extra), nil, cookie))
}

// tokens は org を指定した認可要求で、画面を出さずにトークンを得る。
func (e orgParamEnv) tokens(t *testing.T, org string) map[string]any {
	t.Helper()
	u := e.authorize(t, e.sam, url.Values{"org": {org}, "prompt": {"none"}})
	st, tok := e.p.exchange(t, u.Query().Get("code"), nil)
	if st != 200 {
		t.Fatalf("org %s: %s: %d %v", org, u, st, tok)
	}
	return tok
}

// TestAuthorizeOrg は、org を変えた認可要求がそれぞれの Org のトークンを得て、前のトークンもセッションの active な Org も変えないこと。
func TestAuthorizeOrg(t *testing.T) {
	e := newOrgParamEnv(t)
	acme, beta := e.tokens(t, e.acme), e.tokens(t, e.beta)
	for org, tok := range map[string]map[string]any{e.acme: acme, e.beta: beta, e.private: e.tokens(t, e.private)} {
		if in := e.p.introspect(t, tok["access_token"].(string)); in["active"] != true || in["org_id"] != org {
			t.Fatalf("introspect for %s: %v", org, in)
		}
	}
	if got := e.activeOrgPublic(t, e.sam); got != e.private {
		t.Fatalf("active org = %s after authorizing, want it unchanged (%s)", got, e.private)
	}
	if code, _ := e.me(t, e.sam); code != 200 {
		t.Fatalf("session after authorizing: %d", code)
	}
	// 指定しなければ、今までどおり active な Org。
	st, tok := e.p.exchange(t, e.authorize(t, e.sam, nil).Query().Get("code"), nil)
	if st != 200 || e.p.introspect(t, tok["access_token"].(string))["org_id"] != e.private {
		t.Fatalf("without org: %d %v", st, tok)
	}
	// Org を停止すれば、その Org のトークンだけが使えなくなる。
	if code, out := e.admin(t, "/v1/admin/orgs/"+e.acme+"/suspensions", e.root, map[string]any{"category": "billing", "reason": "x"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if e.p.introspect(t, acme["access_token"].(string))["active"] != false || e.p.introspect(t, beta["access_token"].(string))["active"] != true {
		t.Fatal("suspending one org must end only its tokens")
	}
}

// TestAuthorizeOrgPushedAndLogin は、PAR で預けた org と、ログインから始めた要求の org が効くこと。
func TestAuthorizeOrgPushedAndLogin(t *testing.T) {
	e := newOrgParamEnv(t)
	st, out := e.p.push(t, url.Values{"org": {e.beta}})
	if st != http.StatusCreated {
		t.Fatalf("push: %d %v", st, out)
	}
	// authorize に付けた org ではなく、預けたものを読む。
	u := location(t, e.oidcDo(t, "GET", oidcAuthorize+"?"+url.Values{"client_id": {e.p.clientID}, "request_uri": {out["request_uri"].(string)},
		"org": {e.acme}}.Encode(), nil, e.sam))
	st, tok := e.p.exchange(t, u.Query().Get("code"), nil)
	if st != 200 || e.p.introspect(t, tok["access_token"].(string))["org_id"] != e.beta {
		t.Fatalf("pushed: %s %d %v", u, st, tok)
	}
	code, _ := e.p.login(t, "sam@example.com", url.Values{"org": {e.acme}})
	st, tok = e.p.exchange(t, code, nil)
	if st != 200 || e.p.introspect(t, tok["access_token"].(string))["org_id"] != e.acme {
		t.Fatalf("after login: %d %v", st, tok)
	}
}

// TestAuthorizeOrgDenied は、所属していない・停止中・無い Org が同じ応答になり、active な Org に落ちないこと。
func TestAuthorizeOrgDenied(t *testing.T) {
	e := newOrgParamEnv(t)
	if code, out := e.admin(t, "/v1/admin/orgs/"+e.acme+"/suspensions", e.root, map[string]any{"category": "billing", "reason": "x"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	var first url.Values
	for name, org := range map[string]string{"not a member": e.foreign, "suspended": e.acme, "missing": "org_00000000000000000000000000", "not an id": "Acme"} {
		u := e.authorize(t, e.sam, url.Values{"org": {org}})
		q := u.Query()
		if q.Get("error") != "access_denied" || q.Get("state") != e.p.state || q.Has("code") {
			t.Fatalf("%s: %s", name, u)
		}
		q.Del("state")
		if first == nil {
			first = q
		}
		if q.Encode() != first.Encode() {
			t.Fatalf("%s: %v differs from %v", name, q, first)
		}
	}
	for _, v := range []url.Values{{"org": {e.beta, e.acme}}, {"org": {""}}} {
		if u := e.authorize(t, e.sam, v); u.Query().Get("error") != "invalid_request" {
			t.Fatalf("%v: %s", v, u)
		}
	}
}

// TestAuthorizeOrgActiveUnavailable は、active な Org が停止しても、使えるほかの Org には向けられること。
func TestAuthorizeOrgActiveUnavailable(t *testing.T) {
	e := newOrgParamEnv(t)
	var code int
	if code, _, e.sam = e.post(t, e.sam, "/v1/me/orgs/"+e.acme+":switch", nil); code != 200 {
		t.Fatalf("switch: %d", code)
	}
	if code, out := e.admin(t, "/v1/admin/orgs/"+e.acme+"/suspensions", e.root, map[string]any{"category": "billing", "reason": "x"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	e.advance(e.e.cfg.Security.Session.ValidityMaxDelay.D() + time.Second)
	for _, v := range []url.Values{nil, {"org": {e.acme}}} {
		if u := e.authorize(t, e.sam, v); u.Query().Get("error") != "access_denied" {
			t.Fatalf("%v: %s", v, u)
		}
	}
	e.tokens(t, e.beta)
}

// TestAuthorizeOrgLifetime は、求めた Org の寿命を超えたセッションに再認証を求め、発行済みのトークンもその Org の寿命で切れること。
func TestAuthorizeOrgLifetime(t *testing.T) {
	e := newOrgParamEnv(t)
	if code, out := e.putSettings(t, e.boss, e.beta, map[string]any{"absolute_lifetime_seconds": 3600}); code != 200 {
		t.Fatalf("settings: %d %v", code, out)
	}
	acme, beta := e.tokens(t, e.acme), e.tokens(t, e.beta)
	e.advance(2 * time.Hour)
	if st, out := e.p.refresh(t, beta["refresh_token"].(string)); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh beyond the org's lifetime: %d %v", st, out)
	}
	if st, out := e.p.refresh(t, acme["refresh_token"].(string)); st != 200 {
		t.Fatalf("refresh of the other org: %d %v", st, out)
	}
	if u := e.authorize(t, e.sam, url.Values{"org": {e.beta}, "prompt": {"none"}}); u.Query().Get("error") != "login_required" {
		t.Fatalf("prompt=none: %s", u)
	}
	u := e.authorize(t, e.sam, url.Values{"org": {e.beta}})
	if u.Path != "/login" {
		t.Fatalf("not sent to login: %s", u)
	}
	back := u.Query().Get("return_to")
	// 前からのセッションのまま戻っても、コードは出ない。
	if again := location(t, e.oidcDo(t, "GET", back, nil, e.sam)); again.Path != "/login" {
		t.Fatalf("resumed with the old session: %s", again)
	}
	_, fresh := e.login(t, "sam@example.com")
	st, tok := e.p.exchange(t, e.p.code(t, e.oidcDo(t, "GET", back, nil, fresh)), nil)
	if st != 200 || e.p.introspect(t, tok["access_token"].(string))["org_id"] != e.beta {
		t.Fatalf("after reauthentication: %d %v", st, tok)
	}
}
