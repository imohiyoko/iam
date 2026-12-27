package app

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// saOrg は、owner・admin（ann）・member（max）がいる Org。
type saOrg struct {
	*loginEnv
	t                         *testing.T
	id, base, owner, ann, max string
}

func newSAOrg(t *testing.T, l *loginEnv, name, domain string) saOrg {
	t.Helper()
	o := saOrg{loginEnv: l, t: t}
	_, o.owner = l.login(t, "boss@"+domain)
	o.id = l.sharedOrg(t, o.owner, name)
	o.base = "/v1/me/orgs/" + o.id
	l.join(t, o.owner, o.id, "ann@"+domain, "admin")
	_, o.ann = l.login(t, "ann@"+domain)
	l.join(t, o.owner, o.id, "max@"+domain, "member")
	_, o.max = l.login(t, "max@"+domain)
	return o
}

// as は cookie の人として呼び、want でなければ止める。reason が空でなければ誤りの符号も確かめる。
func (o saOrg) as(cookie string, want int, reason, method, path string, body any) map[string]any {
	o.t.Helper()
	code, out := o.meDo(o.t, method, cookie, o.base+path, body)
	if code != want || (reason != "" && out["error"] != reason) {
		o.t.Fatalf("%s %s: %d %v, want %d %s", method, path, code, out, want, reason)
	}
	return out
}

func (o saOrg) create(cookie, name string) string {
	o.t.Helper()
	return o.as(cookie, 201, "", "POST", "/service-accounts", map[string]any{"name": name})["id"].(string)
}

func (o saOrg) secret(cookie, sa, typ string) (id, secret string) {
	o.t.Helper()
	out := o.as(cookie, 201, "", "POST", "/service-accounts/"+sa+"/credentials", map[string]any{"type": typ})
	return out["id"].(string), out["secret"].(string)
}

func (o saOrg) list(cookie string) []string {
	o.t.Helper()
	ids := []string{}
	for _, x := range o.as(cookie, 200, "", "GET", "/service-accounts", nil)["service_accounts"].([]any) {
		ids = append(ids, x.(map[string]any)["id"].(string))
	}
	return ids
}

func saEnv(t *testing.T, edit func(*config.Config)) *loginEnv {
	return featureEnv(t, edit, feature.Org, feature.ServiceAccounts, feature.OrgServiceAccounts, feature.ResourceIndicators, feature.OrgAuditLog)
}

func ccForm(resource string) url.Values {
	f := url.Values{"grant_type": {"client_credentials"}}
	if resource != "" {
		f.Set("resource", resource)
	}
	return f
}

// TestOrgServiceAccounts は Org の管理者が自分の Org のサービスアカウントを作り、認証情報を入れ替え、消せること。
func TestOrgServiceAccounts(t *testing.T) {
	l := saEnv(t, nil)
	o := newSAOrg(t, l, "Acme", "acme.example")

	o.as(o.max, 403, "", "GET", "/service-accounts", nil)
	o.as(o.max, 403, "", "POST", "/service-accounts", map[string]any{"name": "x"})
	o.as(o.ann, 400, "invalid_name", "POST", "/service-accounts", map[string]any{"name": " "})
	o.as(o.ann, 400, "invalid_request", "GET", "/service-accounts?limit=0", nil)

	sa := o.create(o.ann, "erp")
	if ids := o.list(o.owner); !slices.Equal(ids, []string{sa}) {
		t.Fatalf("list: %v", ids)
	}
	path := "/service-accounts/" + sa
	if got := o.as(o.ann, 200, "", "GET", path, nil); got["name"] != "erp" || got["available"] != true {
		t.Fatalf("get: %v", got)
	}
	o.as(o.ann, 400, "invalid_credential_type", "POST", path+"/credentials", map[string]any{"type": "password"})
	cid, secret := o.secret(o.ann, sa, "client_secret")
	if code, out := l.token(t, ccForm(""), sa+":"+secret); code != 200 {
		t.Fatalf("token: %d %v", code, out)
	}
	for _, c := range o.as(o.ann, 200, "", "GET", path+"/credentials", nil)["credentials"].([]any) {
		if m := c.(map[string]any); m["secret"] != nil || m["active"] != true {
			t.Fatalf("listed credential: %v", m)
		}
	}
	o.as(o.max, 403, "", "POST", path+"/credentials/"+cid+":revoke", nil)
	if out := o.as(o.ann, 200, "", "POST", path+"/credentials/"+cid+":revoke", nil); out["active"] != false {
		t.Fatalf("revoke: %v", out)
	}
	if code, _ := l.token(t, ccForm(""), sa+":"+secret); code != 401 {
		t.Fatalf("token with a revoked secret: %d", code)
	}
	o.as(o.ann, 204, "", "DELETE", path, nil)
	o.as(o.ann, 404, "", "GET", path, nil)
	o.as(o.ann, 404, "", "POST", path+"/credentials", map[string]any{"type": "api_key"})
	if ids := o.list(o.ann); len(ids) != 0 {
		t.Fatalf("list after delete: %v", ids)
	}

	// Org の監査ログに、作成から削除まで出る。
	seen := map[string]bool{}
	for _, e := range o.as(o.owner, 200, "", "GET", "/audit-events?limit=200", nil)["events"].([]any) {
		seen[e.(map[string]any)["type"].(string)] = true
	}
	for _, typ := range []string{"service_account.created", "service_account.credential_created", "service_account.token_issued",
		"service_account.credential_revoked", "service_account.deleted"} {
		if !seen[typ] {
			t.Errorf("%s is not in the org's audit log", typ)
		}
	}
}

// TestOrgServiceAccountsIsolation は、ほかの Org と realm のサービスアカウントが見えず、変えられないこと。
func TestOrgServiceAccountsIsolation(t *testing.T) {
	l := saEnv(t, nil)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	a, b := newSAOrg(t, l, "Acme", "acme.example"), newSAOrg(t, l, "Beta", "beta.example")
	victim := b.create(b.owner, "victim")
	cid, _ := b.secret(b.owner, victim, "api_key")
	sus := b.as(b.owner, 201, "", "POST", "/service-accounts/"+victim+"/suspensions", map[string]any{"reason": "x"})["id"].(string)
	mine := a.create(a.owner, "mine")
	realmSA, _ := l.serviceAccountSecret(t, root, "batch")

	if ids := a.list(a.owner); !slices.Equal(ids, []string{mine}) {
		t.Fatalf("list: %v", ids)
	}
	for _, sa := range []string{victim, realmSA, "sva_none"} {
		p := "/service-accounts/" + sa
		a.as(a.owner, 404, "not_found", "GET", p, nil)
		a.as(a.owner, 404, "not_found", "GET", p+"/credentials", nil)
		a.as(a.owner, 404, "not_found", "GET", p+"/suspensions", nil)
		a.as(a.owner, 404, "not_found", "POST", p+"/credentials", map[string]any{"type": "api_key"})
		a.as(a.owner, 404, "not_found", "POST", p+"/credentials/"+cid+":revoke", nil)
		a.as(a.owner, 404, "not_found", "POST", p+"/suspensions", map[string]any{"reason": "x"})
		a.as(a.owner, 404, "not_found", "POST", p+"/suspensions/"+sus+":lift", map[string]any{"reason": "x"})
		a.as(a.owner, 404, "not_found", "DELETE", p, nil)
	}
	// 自分のサービスアカウントのパスに、ほかの Org の認証情報・停止を入れても通らない。
	a.as(a.owner, 404, "not_found", "POST", "/service-accounts/"+mine+"/credentials/"+cid+":revoke", nil)
	a.as(a.owner, 404, "not_found", "POST", "/service-accounts/"+mine+"/suspensions/"+sus+":lift", map[string]any{"reason": "x"})
	// 所属しない Org のパスは、Org ごと無い。
	if code, _ := l.meDo(t, "GET", a.owner, b.base+"/service-accounts", nil); code != 404 {
		t.Fatalf("list of another org: %d", code)
	}
	if got := b.as(b.owner, 200, "", "GET", "/service-accounts/"+victim+"/credentials", nil)["credentials"].([]any); got[0].(map[string]any)["active"] != true {
		t.Fatalf("victim's credential changed: %v", got)
	}
}

// TestOrgServiceAccountResources は、運営者が Org のサービスアカウントに開いたリソースにだけトークンを取れ、閉じると発行済みのトークンも
// 使えなくなること。
func TestOrgServiceAccountResources(t *testing.T) {
	l := saEnv(t, nil)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	rs := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	o := newSAOrg(t, l, "Acme", "acme.example")
	sa := o.create(o.ann, "erp")
	_, secret := o.secret(o.ann, sa, "client_secret")
	realmSA, realmSecret := l.serviceAccountSecret(t, root, "batch")

	closed := map[string]any{"uri": "https://internal.example.com/", "name": "Internal", "scopes": []string{"all"}}
	open := map[string]any{"uri": ordersAPI, "name": "Orders", "scopes": []string{"orders:read"}, "org_service_accounts": true}
	if code, out := l.admin(t, "/v1/admin/oauth/resources", root, closed); code != 201 || out["org_service_accounts"] != false {
		t.Fatalf("create closed: %d %v", code, out)
	}
	code, res := l.admin(t, "/v1/admin/oauth/resources", root, open)
	if code != 201 || res["org_service_accounts"] != true {
		t.Fatalf("create open: %d %v", code, res)
	}

	got := o.as(o.ann, 200, "", "GET", "/service-account-resources", nil)["resources"].([]any)
	if len(got) != 1 || got[0].(map[string]any)["uri"] != ordersAPI {
		t.Fatalf("resources: %v", got)
	}
	o.as(o.max, 403, "", "GET", "/service-account-resources", nil)

	if code, out := l.token(t, ccForm("https://internal.example.com/"), sa+":"+secret); code != 400 || out["error"] != "invalid_target" {
		t.Fatalf("closed resource: %d %v", code, out)
	}
	if code, out := l.token(t, ccForm(ordersAPI), realmSA+":"+realmSecret); code != 400 || out["error"] != "invalid_target" {
		t.Fatalf("realm account on a resource open to orgs: %d %v", code, out)
	}
	code, tok := l.token(t, ccForm(ordersAPI), sa+":"+secret)
	if code != 200 {
		t.Fatalf("open resource: %d %v", code, tok)
	}
	at := tok["access_token"].(string)
	if in := rs.introspect(t, at); in["active"] != true || in["org_id"] != o.id || in["sub"] != sa {
		t.Fatalf("introspect: %v", in)
	}
	open["org_service_accounts"] = false
	if code, out := l.adminDo(t, "PUT", root, "/v1/admin/oauth/resources/"+res["id"].(string), open); code != 200 {
		t.Fatalf("close: %d %v", code, out)
	}
	if in := rs.introspect(t, at); in["active"] != false {
		t.Fatalf("introspect after closing: %v", in)
	}
}

// TestOrgServiceAccountsUnavailable は、サービスアカウントの停止と、Org の停止・削除で、発行済みのトークンが次の検証から使えないこと。
func TestOrgServiceAccountsUnavailable(t *testing.T) {
	l := saEnv(t, nil)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	rs := l.registerRP(t, root, map[string]any{"token_endpoint_auth_method": "client_secret"})
	if code, out := l.admin(t, "/v1/admin/oauth/resources", root, map[string]any{"uri": ordersAPI, "name": "Orders", "scopes": []string{"orders:read"},
		"org_service_accounts": true}); code != 201 {
		t.Fatalf("resource: %d %v", code, out)
	}
	o := newSAOrg(t, l, "Acme", "acme.example")
	sa := o.create(o.ann, "erp")
	path := "/service-accounts/" + sa
	_, secret := o.secret(o.ann, sa, "client_secret")
	_, tok := l.token(t, ccForm(ordersAPI), sa+":"+secret)
	at := tok["access_token"].(string)
	active := func(want bool, when string) {
		t.Helper()
		if in := rs.introspect(t, at); in["active"] != want {
			t.Fatalf("%s: %v", when, in)
		}
	}
	active(true, "issued")

	sus := o.as(o.ann, 201, "", "POST", path+"/suspensions", map[string]any{"reason": "leaked"})
	if sus["service_account_id"] != sa || sus["active"] != true || sus["category"] != "customer_request" {
		t.Fatalf("suspend: %v", sus)
	}
	active(false, "account suspended")
	if got := o.as(o.ann, 200, "", "GET", path, nil); got["available"] != false {
		t.Fatalf("get while suspended: %v", got)
	}
	o.as(o.ann, 200, "", "POST", path+"/suspensions/"+sus["id"].(string)+":lift", map[string]any{"reason": "rotated"})
	active(true, "lifted")

	// 運営者による停止は、Org の管理者に理由を見せず、解除もさせない。
	code, op := l.admin(t, "/v1/admin/service-accounts/"+sa+"/suspensions", root, map[string]any{"category": "customer_request", "reason": "secret reason"})
	if code != 201 {
		t.Fatalf("operator suspension: %d %v", code, op)
	}
	if got := o.as(o.ann, 200, "", "GET", path+"/suspensions", nil)["suspensions"].([]any); len(got) != 1 {
		t.Fatalf("suspensions: %v", got)
	}
	o.as(o.ann, 404, "", "POST", path+"/suspensions/"+op["id"].(string)+":lift", map[string]any{"reason": "x"})
	n := 0
	for _, e := range o.as(o.owner, 200, "", "GET", "/audit-events?limit=200", nil)["events"].([]any) {
		if e.(map[string]any)["type"] == "service_account.suspended" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d suspensions in the org's audit log, want only the org's own", n)
	}
	if code, out := l.admin(t, "/v1/admin/suspensions/"+op["id"].(string)+":lift", root, map[string]any{"reason": "ok"}); code != 200 {
		t.Fatalf("operator lift: %d %v", code, out)
	}
	active(true, "operator suspension lifted")

	// Org の停止を運営者が解除したら、Org の監査ログにも出る。
	sus = o.as(o.ann, 201, "", "POST", path+"/suspensions", map[string]any{"reason": "again"})
	if code, out := l.admin(t, "/v1/admin/suspensions/"+sus["id"].(string)+":lift", root, map[string]any{"reason": "asked by the org"}); code != 200 {
		t.Fatalf("operator lift of the org's suspension: %d %v", code, out)
	}
	n = 0
	for _, e := range o.as(o.owner, 200, "", "GET", "/audit-events?limit=200", nil)["events"].([]any) {
		if e.(map[string]any)["type"] == "service_account.suspension_lifted" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d lifts in the org's audit log, want the org's two and not the operator's own", n)
	}

	code, orgSus := l.admin(t, "/v1/admin/orgs/"+o.id+"/suspensions", root, map[string]any{"category": "billing", "reason": "unpaid"})
	if code != 201 {
		t.Fatalf("suspend org: %d %v", code, orgSus)
	}
	active(false, "org suspended")
	if code, _ := l.token(t, ccForm(ordersAPI), sa+":"+secret); code != 401 {
		t.Fatalf("token while the org is suspended: %d", code)
	}
	if code, out := l.admin(t, "/v1/admin/suspensions/"+orgSus["id"].(string)+":lift", root, map[string]any{"reason": "paid"}); code != 200 {
		t.Fatalf("lift org: %d %v", code, out)
	}
	active(true, "org suspension lifted")
	if code, out := l.admin(t, "/v1/admin/orgs/"+o.id+":delete", root, map[string]bool{"immediate": true}); code != 200 {
		t.Fatalf("delete org: %d %v", code, out)
	}
	active(false, "org deleted")
}

// TestOrgServiceAccountsOutranked は、自分が持たない権限のサービスアカウントには、止まっている間も、鍵を足せず、止められず、消せないこと。
func TestOrgServiceAccountsOutranked(t *testing.T) {
	l := saEnv(t, nil)
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	o := newSAOrg(t, l, "Acme", "acme.example")
	sa := o.create(o.owner, "hr")
	path := "/service-accounts/" + sa
	cid, _ := o.secret(o.owner, sa, "api_key")
	rid := o.as(o.owner, 201, "", "POST", "/roles", map[string]any{"name": "provisioner", "permissions": []string{role.PermOrgProvision}})["id"].(string)
	bind := map[string]any{"role": rid, "principal_type": "service_account", "principal_id": sa}
	o.as(o.ann, 403, "", "POST", "/role-bindings", bind)
	o.as(o.owner, 201, "", "POST", "/role-bindings", bind)

	refused := func(when string) {
		t.Helper()
		t.Log(when)
		o.as(o.ann, 403, "permission_denied", "POST", path+"/credentials", map[string]any{"type": "api_key"})
		o.as(o.ann, 403, "permission_denied", "POST", path+"/credentials/"+cid+":revoke", nil)
		o.as(o.ann, 403, "permission_denied", "POST", path+"/suspensions", map[string]any{"reason": "x"})
		o.as(o.ann, 403, "permission_denied", "DELETE", path, nil)
	}
	refused("available")
	sus := o.as(o.owner, 201, "", "POST", path+"/suspensions", map[string]any{"reason": "pause"})["id"].(string)
	refused("suspended")
	o.as(o.ann, 403, "permission_denied", "POST", path+"/suspensions/"+sus+":lift", map[string]any{"reason": "x"})
	// 管理 API も同じ：サービスアカウントの管理だけの運営者は、止まっている間も鍵を足せない。
	if code, out := l.admin(t, "/v1/admin/service-accounts/"+sa+"/credentials", root, map[string]any{"type": "api_key"}); code != 403 {
		t.Fatalf("operator without the org's permissions: %d %v", code, out)
	}
	o.as(o.owner, 200, "", "POST", path+"/suspensions/"+sus+":lift", map[string]any{"reason": "resume"})
	o.as(o.owner, 201, "", "POST", path+"/credentials", map[string]any{"type": "api_key"})

	// realm の範囲の権限を持つものは、Org の owner でも扱えない。
	if code, out := l.admin(t, "/v1/admin/role-bindings", root, map[string]any{"role": role.RealmSupport, "principal_type": "service_account",
		"principal_id": sa}); code != 201 {
		t.Fatalf("realm grant: %d %v", code, out)
	}
	o.as(o.owner, 403, "permission_denied", "POST", path+"/credentials", map[string]any{"type": "api_key"})

	// 同じ名前の権限を Org の中だけで持つ人は、realm 全体に持つものを扱えない。
	if code, out := l.admin(t, "/v1/admin/permission-catalogs", root, map[string]any{"prefix": "docs", "display_name": "Docs",
		"permissions": []map[string]any{{"name": "docs.doc:read"}}}); code != 201 {
		t.Fatalf("catalog: %d %v", code, out)
	}
	code, rr := l.admin(t, "/v1/admin/roles", root, map[string]any{"name": "reader", "permissions": []string{"docs.doc:read"}})
	if code != 201 {
		t.Fatalf("realm role: %d %v", code, rr)
	}
	wide := o.create(o.owner, "wide")
	boss, _ := l.login(t, "boss@acme.example")
	ann, _ := l.login(t, "ann@acme.example")
	for typ, id := range map[string]string{"user": boss["user_id"].(string), "service_account": wide} {
		if code, out := l.admin(t, "/v1/admin/role-bindings", root, map[string]any{"role": rr["id"], "principal_type": typ, "principal_id": id}); code != 201 {
			t.Fatalf("realm grant to %s: %d %v", typ, code, out)
		}
	}
	// ann には、同じ権限を Org の範囲でだけ渡す。
	orgRole := o.as(o.owner, 201, "", "POST", "/roles", map[string]any{"name": "reader", "permissions": []string{"docs.doc:read"}})["id"]
	o.as(o.owner, 201, "", "POST", "/role-bindings", map[string]any{"role": orgRole, "principal_type": "user", "principal_id": ann["user_id"]})
	o.as(o.ann, 403, "permission_denied", "POST", "/service-accounts/"+wide+"/credentials", map[string]any{"type": "api_key"})
	o.as(o.owner, 201, "", "POST", "/service-accounts/"+wide+"/credentials", map[string]any{"type": "api_key"})
	local := o.create(o.owner, "local")
	o.as(o.owner, 201, "", "POST", "/role-bindings", map[string]any{"role": orgRole, "principal_type": "service_account", "principal_id": local})
	o.as(o.ann, 201, "", "POST", "/service-accounts/"+local+"/credentials", map[string]any{"type": "api_key"})
}

// TestOrgServiceAccountsGuards は、数の上限、直近の本人確認、個人 Org、止まっているフィーチャー。
func TestOrgServiceAccountsGuards(t *testing.T) {
	l := saEnv(t, func(c *config.Config) { c.ServiceAccounts.MaxPerOrg = 2 })
	o, b := newSAOrg(t, l, "Acme", "acme.example"), newSAOrg(t, l, "Beta", "beta.example")
	first := o.create(o.ann, "one")
	o.create(o.ann, "two")
	o.as(o.ann, 409, "too_many_service_accounts", "POST", "/service-accounts", map[string]any{"name": "three"})
	b.create(b.ann, "one") // ほかの Org の数には入らない
	out := o.as(o.ann, 200, "", "GET", "/service-accounts?limit=1", nil)
	next, _ := out["next_cursor"].(string)
	if out = o.as(o.ann, 200, "", "GET", "/service-accounts?limit=1&after="+next, nil); next == "" || out["next_cursor"] != nil || len(out["service_accounts"].([]any)) != 1 {
		t.Fatalf("second page after %q: %v", next, out)
	}
	o.as(o.ann, 204, "", "DELETE", "/service-accounts/"+first, nil)
	second := o.create(o.ann, "three")

	_, me := l.meDo(t, "GET", o.ann, "/v1/me/orgs", nil)
	for _, x := range me["orgs"].([]any) {
		if m := x.(map[string]any); m["kind"] == "personal" {
			if code, out := l.meDo(t, "GET", o.ann, "/v1/me/orgs/"+m["id"].(string)+"/service-accounts", nil); code != 409 || out["error"] != "personal_org" {
				t.Fatalf("personal org: %d %v", code, out)
			}
		}
	}

	l.e.deps.Clock.(interface{ Advance(time.Duration) }).Advance(l.e.cfg.Security.Session.MaxAuthAge.Default.D() + time.Minute)
	p := "/service-accounts/" + second
	o.as(o.ann, 200, "", "GET", p, nil)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/service-accounts", map[string]any{"name": "x"}}, {"DELETE", p, nil}, {"POST", p + "/credentials", map[string]any{"type": "api_key"}},
		{"POST", p + "/credentials/sac_x:revoke", nil}, {"POST", p + "/suspensions", map[string]any{"reason": "x"}},
		{"POST", p + "/suspensions/sus_x:lift", map[string]any{"reason": "x"}},
	} {
		o.as(o.ann, 401, "reauthentication_required", c.method, c.path, c.body)
	}

	off := featureEnv(t, nil, feature.Org, feature.ServiceAccounts)
	x := newSAOrg(t, off, "Acme", "acme.example")
	x.as(x.owner, 404, "", "GET", "/service-accounts", nil)
	x.as(x.owner, 404, "", "GET", "/service-account-resources", nil)
}
