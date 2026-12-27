package app

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/authn/samlidp"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/console"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// 連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）を HTTP で確かめる。

// appAccessEnv は、共有 Org（acme・beta）の両方に所属する sam と、どちらにも所属しない zed がいる環境。
type appAccessEnv struct {
	*loginEnv
	root, boss, sam, zed string
	samID, zedID         string
	acme, beta           string
}

func newAppAccessEnv(t *testing.T, extra ...string) appAccessEnv {
	t.Helper()
	l := featureEnv(t, nil, append([]string{feature.Org}, extra...)...)
	e := appAccessEnv{loginEnv: l}
	_, e.root = l.operator(t, "root@example.com", role.RealmOwner)
	_, e.boss = l.login(t, "boss@example.com")
	e.acme, e.beta = l.sharedOrg(t, e.boss, "Acme"), l.sharedOrg(t, e.boss, "Beta")
	l.join(t, e.boss, e.acme, "sam@example.com", "member")
	e.sam = l.join(t, e.boss, e.beta, "sam@example.com", "member")
	_, e.zed = l.login(t, "zed@example.com")
	e.samID, e.zedID = l.userID(t, "sam@example.com"), l.userID(t, "zed@example.com")
	return e
}

// in は sam のセッションの active な Org を org にする。
func (e *appAccessEnv) in(t *testing.T, org string) {
	t.Helper()
	if e.activeOrgPublic(t, e.sam) == org {
		return
	}
	code, out, cookie := e.post(t, e.sam, "/v1/me/orgs/"+org+":switch", nil)
	if code != 200 {
		t.Fatalf("switch to %s: %d %v", org, code, out)
	}
	e.sam = cookie
}

func accessPath(kind, id string) string { return "/v1/admin/app-access/" + kind + "/" + id }

// allow は連携先を使える相手を置き換える。
func (e appAccessEnv) allow(t *testing.T, kind, id string, orgs, groups, users []string) map[string]any {
	t.Helper()
	code, out := e.adminDo(t, "PUT", e.root, accessPath(kind, id), map[string]any{"orgs": append([]string{}, orgs...),
		"groups": append([]string{}, groups...), "users": append([]string{}, users...)})
	if code != 200 || out["restricted"] != true {
		t.Fatalf("put app access: %d %v", code, out)
	}
	return out
}

func (e appAccessEnv) group(t *testing.T, org, name string, members ...string) string {
	t.Helper()
	code, out := e.meDo(t, "POST", e.boss, "/v1/me/orgs/"+org+"/groups", map[string]any{"name": name})
	if code != 201 {
		t.Fatalf("create group: %d %v", code, out)
	}
	g := out["id"].(string)
	for _, m := range members {
		e.member(t, org, g, "user", m, nil)
	}
	return g
}

func (e appAccessEnv) member(t *testing.T, org, group, typ, id string, until *time.Time) {
	t.Helper()
	body := map[string]any{"principal_type": typ, "principal_id": id}
	if until != nil {
		body["valid_until"] = until.Format(time.RFC3339)
	}
	if code, out := e.meDo(t, "POST", e.boss, "/v1/me/orgs/"+org+"/groups/"+group+"/members", body); code != 204 {
		t.Fatalf("add member: %d %v", code, out)
	}
}

// oidcCode は画面を出さない認可要求の結果（認可コードか、エラー）を返す。
func (p *rp) oidcCode(t *testing.T, cookie string, extra url.Values) (code, errCode string) {
	t.Helper()
	q := url.Values{"prompt": {"none"}}
	for k, v := range extra {
		q[k] = v
	}
	u := location(t, p.l.oidcDo(t, "GET", p.authorizeURL(q), nil, cookie))
	return u.Query().Get("code"), u.Query().Get("error")
}

func (e appAccessEnv) wantOIDC(t *testing.T, what string, p *rp, cookie string, extra url.Values, ok bool) {
	t.Helper()
	code, errCode := p.oidcCode(t, cookie, extra)
	if ok && code == "" || !ok && (code != "" || errCode != "access_denied") {
		t.Fatalf("%s: code=%q error=%q, want allowed=%v", what, code, errCode, ok)
	}
}

func TestAppAccessOIDC(t *testing.T) {
	e := newAppAccessEnv(t)
	p := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	other := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})

	// 絞っていなければ、今までどおり全員が使える。
	if code, out := e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil); code != 200 || out["restricted"] != false {
		t.Fatalf("unrestricted: %d %v", code, out)
	}
	e.in(t, e.acme)
	e.wantOIDC(t, "sam before", p, e.sam, nil, true)
	e.wantOIDC(t, "zed before", p, e.zed, nil, true)

	// Org で絞る。向けた Org が当たるときだけ使える。
	e.allow(t, "client", p.clientID, []string{e.acme}, nil, nil)
	e.wantOIDC(t, "sam in acme", p, e.sam, nil, true)
	e.wantOIDC(t, "sam for beta", p, e.sam, url.Values{"org": {e.beta}}, false)
	e.wantOIDC(t, "zed", p, e.zed, nil, false)
	e.wantOIDC(t, "zed on another client", other, e.zed, nil, true)
	e.in(t, e.beta)
	e.wantOIDC(t, "sam in beta", p, e.sam, nil, false)
	e.wantOIDC(t, "sam in beta for acme", p, e.sam, url.Values{"org": {e.acme}}, true)
	ev := e.lastAudit(t, "app_access.denied")
	if ev.Result != audit.ResultFailure || ev.Actor.ID != e.samID || ev.OrgID != e.beta || ev.Details["app_id"] != p.clientID || ev.Details["app_kind"] != "client" {
		t.Fatalf("denied audit: %+v", ev)
	}

	// 人で絞れば、どの Org でも使える。
	e.allow(t, "client", p.clientID, nil, nil, []string{e.samID})
	e.wantOIDC(t, "sam by user", p, e.sam, nil, true)
	e.wantOIDC(t, "zed by user", p, e.zed, nil, false)

	// 相手が 1 つも無ければだれも使えない。外せば元に戻る。
	e.allow(t, "client", p.clientID, nil, nil, nil)
	e.wantOIDC(t, "sam nobody", p, e.sam, nil, false)
	if code, out := e.admin(t, accessPath("client", p.clientID)+":delete", e.root, nil); code != 204 {
		t.Fatalf("remove: %d %v", code, out)
	}
	e.wantOIDC(t, "zed after removal", p, e.zed, nil, true)
}

// TestAppAccessIssuedTokens は、絞った後は発行済みのトークンと認可コードも使えないこと。
func TestAppAccessIssuedTokens(t *testing.T) {
	e := newAppAccessEnv(t)
	p := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	code, _ := p.oidcCode(t, e.zed, nil)
	st, tok := p.exchange(t, code, nil)
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, tok)
	}
	access, refresh := tok["access_token"].(string), tok["refresh_token"].(string)
	pending, _ := p.oidcCode(t, e.zed, nil)
	e.allow(t, "client", p.clientID, []string{e.acme}, nil, nil)
	if p.introspect(t, access)["active"] != false || p.introspect(t, refresh)["active"] != false {
		t.Fatal("tokens stay active after restricting")
	}
	if st, _ := e.userinfo(t, access); st != 401 {
		t.Fatalf("userinfo: %d", st)
	}
	if st, out := p.exchange(t, pending, nil); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("pending code: %d %v", st, out)
	}
	if st, out := p.refresh(t, refresh); st != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh: %d %v", st, out)
	}
	// ほかの連携先のセッションは残る。
	if code, _ := e.me(t, e.zed); code != 200 {
		t.Fatalf("session: %d", code)
	}
	// 絞る前から使える人のトークンは切れない。
	e.in(t, e.acme)
	code, _ = p.oidcCode(t, e.sam, nil)
	if st, tok = p.exchange(t, code, nil); st != 200 || p.introspect(t, tok["access_token"].(string))["active"] != true {
		t.Fatalf("allowed user: %d %v", st, tok)
	}
}

func TestAppAccessGroups(t *testing.T) {
	e := newAppAccessEnv(t, feature.NestedGroups)
	p := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	sales := e.group(t, e.acme, "Sales")
	e.allow(t, "client", p.clientID, nil, []string{sales}, nil)
	e.in(t, e.acme)
	e.wantOIDC(t, "not in the group", p, e.sam, nil, false)

	// 期限付きの所属は、期限までだけ当たる。発行済みのトークンも期限で切れる。
	until := e.a.deps.Clock.Now().Add(2 * time.Minute)
	e.member(t, e.acme, sales, "user", e.samID, &until)
	code, _ := p.oidcCode(t, e.sam, nil)
	st, tok := p.exchange(t, code, nil)
	if st != 200 || p.introspect(t, tok["access_token"].(string))["active"] != true {
		t.Fatalf("in the group: %d %v", st, tok)
	}
	// Org の Group は、ほかの Org に向けたログインには当たらない。
	e.wantOIDC(t, "group from another org", p, e.sam, url.Values{"org": {e.beta}}, false)
	e.advance(3 * time.Minute)
	if p.introspect(t, tok["access_token"].(string))["active"] != false {
		t.Fatal("token outlives the group membership")
	}
	e.wantOIDC(t, "membership expired", p, e.sam, nil, false)

	// ネストした Group。
	tokyo := e.group(t, e.acme, "Tokyo", e.samID)
	e.wantOIDC(t, "before nesting", p, e.sam, nil, false)
	e.member(t, e.acme, sales, "group", tokyo, nil)
	e.wantOIDC(t, "nested", p, e.sam, nil, true)

	// Group を消しても開かない。絞り込みは残る。
	if code, out := e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil); code != 200 || !slices.Equal(out["groups"].([]any), []any{sales}) {
		t.Fatalf("get: %d %v", code, out)
	}
	if code, out := e.meDo(t, "POST", e.boss, "/v1/me/orgs/"+e.acme+"/groups/"+sales+":delete", nil); code != 204 {
		t.Fatalf("delete group: %d %v", code, out)
	}
	e.wantOIDC(t, "group deleted", p, e.sam, nil, false)
	if code, out := e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil); code != 200 || out["restricted"] != true || len(out["groups"].([]any)) != 0 {
		t.Fatalf("get after deleting the group: %d %v", code, out)
	}
}

func (e appAccessEnv) samlSSO(t *testing.T, id, cookie string) url.Values {
	t.Helper()
	w := e.oidcDo(t, "GET", samlidp.SSOPath+"?"+samlRedirect(samlAuthnRequest(id, e.a.deps.Clock.Now(), ""), "", false), nil, cookie)
	if w.Code != 200 {
		t.Fatalf("saml sso: %d %s", w.Code, w.Body)
	}
	_, vals := samlPosted(t, w.Body.String())
	return vals
}

func TestAppAccessSAML(t *testing.T) {
	e := newAppAccessEnv(t, feature.SAMLIdP)
	sp := e.registerSAMLSP(t, e.root, map[string]any{"allow_idp_initiated": true})
	id := sp["id"].(string)
	e.samlVerify(t, e.samlSSO(t, "_a1", e.zed).Get("SAMLResponse"), "_a1")
	e.allow(t, "saml_sp", id, []string{e.acme}, nil, nil)
	issued := countType(e.auditTypes(t), "saml_idp.assertion_issued")
	if st := samlStatus(t, e.samlSSO(t, "_a2", e.zed).Get("SAMLResponse")); st != samlidp.StatusRequestDenied {
		t.Fatalf("zed: %s", st)
	}
	// IdP-initiated でも同じ。
	w := e.oidcDo(t, "GET", samlidp.InitPath+"?sp="+url.QueryEscape(samlSP), nil, e.zed)
	if _, vals := samlPosted(t, w.Body.String()); samlStatus(t, vals.Get("SAMLResponse")) != samlidp.StatusRequestDenied {
		t.Fatalf("idp initiated: %s", w.Body)
	}
	if n := countType(e.auditTypes(t), "saml_idp.assertion_issued"); n != issued {
		t.Fatalf("assertions issued: %d, want %d", n, issued)
	}
	e.in(t, e.acme)
	e.samlVerify(t, e.samlSSO(t, "_a3", e.sam).Get("SAMLResponse"), "_a3")

	// SP の登録を置き換えても、絞り込みは残る。
	if code, out := e.adminDo(t, "PUT", e.root, "/v1/admin/saml/service-providers/"+id, map[string]any{"entity_id": samlSP, "name": "App",
		"acs": []map[string]any{{"url": samlACS}}}); code != 200 {
		t.Fatalf("update sp: %d %v", code, out)
	}
	if st := samlStatus(t, e.samlSSO(t, "_a4", e.zed).Get("SAMLResponse")); st != samlidp.StatusRequestDenied {
		t.Fatalf("zed after update: %s", st)
	}
	// SP を消せば、絞り込みも消える。
	if code, out := e.admin(t, "/v1/admin/saml/service-providers/"+id+":delete", e.root, nil); code != 204 {
		t.Fatalf("delete sp: %d %v", code, out)
	}
	if n := e.restricted(t, port.AppSAMLSP); n != 0 {
		t.Fatalf("%d restrictions left", n)
	}
}

// restricted は種類 kind の絞り込みの数。
func (l *loginEnv) restricted(t *testing.T, kind port.AppKind) int {
	t.Helper()
	var n int
	if err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		var err error
		n, err = tx.AppAccess().Count(ctx, kind)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAppAccessWSFed(t *testing.T) {
	e := newAppAccessEnv(t, feature.WSFed)
	rp := e.registerWSFed(t, e.root, map[string]any{"realm": wsfedRealm, "name": "Portal", "reply_urls": []string{wsfedReply}})
	signin := func(cookie string) int {
		return e.oidcDo(t, "GET", signinURL(url.Values{"wtrealm": {wsfedRealm}}), nil, cookie).Code
	}
	if c := signin(e.zed); c != 200 {
		t.Fatalf("before: %d", c)
	}
	e.allow(t, "wsfed_rp", rp["id"].(string), []string{e.acme}, nil, nil)
	if c := signin(e.zed); c != 403 {
		t.Fatalf("zed: %d", c)
	}
	e.in(t, e.beta)
	if c := signin(e.sam); c != 403 {
		t.Fatalf("sam in beta: %d", c)
	}
	e.in(t, e.acme)
	if c := signin(e.sam); c != 200 {
		t.Fatalf("sam in acme: %d", c)
	}
	if code, out := e.admin(t, "/v1/admin/wsfed/relying-parties/"+rp["id"].(string)+":delete", e.root, nil); code != 204 || e.restricted(t, port.AppWSFedRP) != 0 {
		t.Fatalf("delete rp: %d %v", code, out)
	}
}

// TestAppAccessDeviceAndCIBA は、端末と CIBA の承認でも確かめること。
func TestAppAccessDeviceAndCIBA(t *testing.T) {
	e := newAppAccessEnv(t, feature.DeviceFlow, feature.CIBA)
	p := e.deviceRP(t, e.root, map[string]any{"token_endpoint_auth_method": "none"})
	e.allow(t, "client", p.clientID, []string{e.acme}, nil, nil)
	_, dev := p.startDevice(t, "openid")
	w := e.oidcDo(t, "POST", oidcDevice, url.Values{"user_code": {dev["user_code"].(string)}, "action": {"approve"}}, e.zed)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "not allowed to use this application") || !strings.Contains(w.Body.String(), `data-step="denied"`) {
		t.Fatalf("device approval: %d %s", w.Code, w.Body)
	}
	if st, out := p.pollDevice(t, dev["device_code"].(string)); st != 400 || out["error"] != "access_denied" {
		t.Fatalf("device token: %d %v", st, out)
	}
	e.in(t, e.acme)
	_, dev = p.startDevice(t, "openid")
	if w := e.oidcDo(t, "POST", oidcDevice, url.Values{"user_code": {dev["user_code"].(string)}, "action": {"approve"}}, e.sam); w.Code != 200 {
		t.Fatalf("device approval by sam: %d", w.Code)
	}
	if st, out := p.pollDevice(t, dev["device_code"].(string)); st != 200 {
		t.Fatalf("device token for sam: %d %v", st, out)
	}

	c := e.cibaRP(t, e.root, map[string]any{"backchannel_token_delivery_mode": "poll"})
	e.allow(t, "client", c.clientID, []string{e.acme}, nil, nil)
	st, out := c.bcAuthorize(t, url.Values{"scope": {"openid"}, "login_hint": {"zed@example.com"}})
	if st != 200 {
		t.Fatalf("bc-authorize: %d %v", st, out)
	}
	_, list := e.meDo(t, "GET", e.zed, "/v1/me/backchannel-requests", nil)
	id := list["backchannel_requests"].([]any)[0].(map[string]any)["id"].(string)
	if code, body := e.mePost(t, e.zed, "/v1/me/backchannel-requests/"+id+":approve", nil); code != 403 || body["error"] != "app_not_allowed" {
		t.Fatalf("ciba approval: %d %v", code, body)
	}
	if st, out := c.pollCIBA(t, out["auth_req_id"].(string)); st != 400 || out["error"] != "access_denied" {
		t.Fatalf("ciba token: %d %v", st, out)
	}
}

func TestAppAccessAdminAPI(t *testing.T) {
	e := newAppAccessEnv(t)
	p := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	path := accessPath("client", p.clientID)
	empty := []string{}
	many := make([]string, 201)
	for i := range many {
		many[i] = e.samID
	}
	for name, body := range map[string]map[string]any{
		"unknown org":   {"orgs": []string{"org_x"}, "groups": empty, "users": empty},
		"unknown group": {"orgs": empty, "groups": []string{"grp_x"}, "users": empty},
		"unknown user":  {"orgs": empty, "groups": empty, "users": []string{"usr_x"}},
		"wrong kind":    {"orgs": []string{e.samID}, "groups": empty, "users": empty},
		"too many":      {"orgs": empty, "groups": empty, "users": many},
		"missing field": {"orgs": []string{e.acme}},
	} {
		if code, out := e.adminDo(t, "PUT", e.root, path, body); code != 400 || out["error"] != "invalid_app_access" {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	// 失敗した置き換えは何も変えない。
	if code, out := e.adminDo(t, "GET", e.root, path, nil); code != 200 || out["restricted"] != false {
		t.Fatalf("after failures: %d %v", code, out)
	}
	if code, _ := e.admin(t, path+":delete", e.root, nil); code != 404 {
		t.Fatalf("remove while unrestricted: %d", code)
	}
	out := e.allow(t, "client", p.clientID, []string{e.acme, e.acme}, nil, []string{e.zedID, e.samID})
	users := []any{e.samID, e.zedID}
	slices.SortFunc(users, func(a, b any) int { return strings.Compare(a.(string), b.(string)) })
	if !slices.Equal(out["orgs"].([]any), []any{e.acme}) || !slices.Equal(out["users"].([]any), users) || out["updated_at"] == nil {
		t.Fatalf("put: %v", out)
	}
	if ev := e.lastAudit(t, "app_access.updated"); ev.Details["app_id"] != p.clientID || ev.Actor.ID == "" {
		t.Fatalf("audit: %+v", ev)
	}
	for _, path := range []string{accessPath("client", "nope"), accessPath("other", p.clientID)} {
		if code, _ := e.adminDo(t, "GET", e.root, path, nil); code != 404 && code != 400 {
			t.Fatalf("%s: %d", path, code)
		}
	}
	for kind, want := range map[string]string{"saml_sp": "saml_idp_disabled", "wsfed_rp": "wsfed_disabled"} {
		if code, out := e.adminDo(t, "GET", e.root, accessPath(kind, "x"), nil); code != 404 || out["error"] != want {
			t.Fatalf("%s: %d %v", kind, code, out)
		}
	}
	// clients:manage が要る。
	_, support := e.operator(t, "support@example.com", role.RealmSupport)
	for _, m := range []string{"GET", "PUT"} {
		if code, _ := e.adminDo(t, m, support, path, map[string]any{"orgs": empty, "groups": empty, "users": empty}); code != 403 {
			t.Fatalf("%s as support: %d", m, code)
		}
	}
	if code, _ := e.admin(t, path+":delete", support, nil); code != 403 {
		t.Fatalf("delete as support: %d", code)
	}
	// 連携先を消せば、絞り込みも消える。
	if code, out := e.admin(t, "/v1/admin/clients/"+p.clientID+":delete", e.root, nil); code != 204 || e.restricted(t, port.AppClient) != 0 {
		t.Fatalf("delete client: %d %v", code, out)
	}
}

// TestAppAccessReservedClient は、組み込みの連携先（運営者の画面）を絞れないこと。
func TestAppAccessReservedClient(t *testing.T) {
	e := newAppAccessEnv(t)
	if err := e.a.deps.Storage.Tx(t.Context(), func(ctx context.Context, tx port.Tx) error {
		return ensureConsoleClient(ctx, tx, e.a.realm.ID, "https://admin.example.com", strings.Repeat("s", 32), e.a.deps.Clock.Now())
	}); err != nil {
		t.Fatal(err)
	}
	if code, out := e.adminDo(t, "PUT", e.root, accessPath("client", console.ClientID),
		map[string]any{"orgs": []string{}, "groups": []string{}, "users": []string{}}); code != http.StatusForbidden || out["error"] != "reserved" {
		t.Fatalf("restrict the console: %d %v", code, out)
	}
}

// TestAppAccessSubjectsGone は、相手の Org・人を消しても連携先が開かないことと、統合した人の分を引き継ぐこと。
func TestAppAccessSubjectsGone(t *testing.T) {
	e := newAppAccessEnv(t, feature.AccountMerge)
	p := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	e.allow(t, "client", p.clientID, []string{e.beta}, nil, []string{e.zedID})
	e.in(t, e.acme)
	e.wantOIDC(t, "sam before the merge", p, e.sam, nil, false)
	if code, out := e.mePost(t, e.sam, "/v1/me/merges", map[string]string{"token": e.mergeToken(t, e.zed)}); code != 200 {
		t.Fatalf("merge: %d %v", code, out)
	}
	_, out := e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil)
	if !slices.Equal(out["users"].([]any), []any{e.samID}) {
		t.Fatalf("after the merge: %v", out)
	}
	e.wantOIDC(t, "sam after the merge", p, e.sam, nil, true)

	if code, out := e.admin(t, "/v1/admin/orgs/"+e.beta+":delete", e.root, map[string]bool{"immediate": true}); code != 200 {
		t.Fatalf("delete org: %d %v", code, out)
	}
	if _, out = e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil); out["restricted"] != true || len(out["orgs"].([]any)) != 0 {
		t.Fatalf("after deleting the org: %v", out)
	}
	_, _ = e.login(t, "gone@example.com")
	gone := e.userID(t, "gone@example.com")
	e.allow(t, "client", p.clientID, nil, nil, []string{gone})
	if code, out := e.admin(t, "/v1/admin/users/"+gone+":delete", e.root, map[string]bool{"immediate": true}); code != 200 {
		t.Fatalf("delete user: %d %v", code, out)
	}
	_, out = e.adminDo(t, "GET", e.root, accessPath("client", p.clientID), nil)
	if out["restricted"] != true || len(out["orgs"].([]any)) != 0 || len(out["users"].([]any)) != 0 {
		t.Fatalf("after deleting the subjects: %v", out)
	}
	e.wantOIDC(t, "boss", p, e.boss, nil, false)
}

// TestDisableSAMLIdPWithAppAccess は、フィーチャーの片付けで SP の絞り込みも消えること。
func TestDisableSAMLIdPWithAppAccess(t *testing.T) {
	l := allFeaturesEnv(t)
	if err := l.a.deps.Storage.Tx(t.Context(), func(ctx context.Context, tx port.Tx) error {
		if err := tx.SAMLIdP().CreateServiceProvider(ctx, port.SAMLServiceProvider{ID: "ssp_1", RealmID: l.a.realm.ID, EntityID: samlSP, Name: "A", Config: []byte("{}")}); err != nil {
			return err
		}
		return tx.AppAccess().Put(ctx, port.AppAccess{RealmID: l.a.realm.ID, App: port.AppRef{Kind: port.AppSAMLSP, ID: "ssp_1"}})
	}); err != nil {
		t.Fatal(err)
	}
	disableWithData(t, l, feature.SAMLIdP, 2)
}

// TestAppAccessDelegation は、絞った連携先が、使えない人のトークンを交換できないこと。
func TestAppAccessDelegation(t *testing.T) {
	e := newAppAccessEnv(t, feature.TokenExchange)
	front := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	back := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	down := e.registerRP(t, e.root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	if code, out := e.setExchange(t, e.root, back.clientID, map[string]any{"audiences": []string{down.clientID}, "subject_clients": []string{front.clientID}}); code != 200 {
		t.Fatalf("exchange policy: %d %v", code, out)
	}
	code, _ := front.oidcCode(t, e.zed, nil)
	_, tok := front.exchange(t, code, nil)
	form := func() url.Values {
		return url.Values{"subject_token": {tok["access_token"].(string)}, "subject_token_type": {provider.TokenTypeAccess}, "audience": {down.clientID}}
	}
	st, out := back.tokenExchange(t, form())
	if st != 200 {
		t.Fatalf("before: %d %v", st, out)
	}
	e.allow(t, "client", back.clientID, []string{e.acme}, nil, nil)
	if back.introspect(t, out["access_token"].(string))["active"] != false {
		t.Fatal("the exchanged token stays active")
	}
	if st, out := back.tokenExchange(t, form()); st == 200 {
		t.Fatalf("exchange for a user who is not allowed: %v", out)
	}
}
