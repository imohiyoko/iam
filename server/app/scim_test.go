package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/dpop/dpoptest"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// SCIM のサーバー（ADR 0137）を HTTP で確かめる。

const (
	scimUserURN  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupURN = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimPatchURN = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

type scimEnv struct {
	*loginEnv
	dns  *fakeDNS
	root string // realm の owner のセッション
}

func newSCIMEnv(t *testing.T, extra ...string) scimEnv {
	t.Helper()
	l := newLoginEnvWith(t, func(c *config.Config) {
		c.Realm.VerifiedVia = []string{"code", "oauth_provider", "sso", "admin", "invitation"}
		on := append([]string{feature.OrgManagedUsers, feature.ServiceAccounts, feature.SCIM}, extra...)
		for _, f := range feature.Registered() {
			if f.DefaultEnabled {
				on = append(on, f.Name)
			}
		}
		c.Features = &on
	}, feature.Registered())
	dns := &fakeDNS{txt: map[string][]string{}}
	l.a.orgs.Resolver = dns
	_, root := l.operator(t, "root@example.com", role.RealmOwner)
	return scimEnv{l, dns, root}
}

// scimOrg は、domain を証明した Org と、その owner、perms を持つ人事システムのサービスアカウント。
type scimOrg struct {
	e                       scimEnv
	id, owner, account, key string
}

func (e scimEnv) org(t *testing.T, name, domain string, perms ...string) scimOrg {
	t.Helper()
	_, owner := e.login(t, "boss@"+domain)
	o := scimOrg{e: e, owner: owner}
	o.id = e.sharedOrg(t, owner, name)
	e.verifiedDomain(t, e.dns, owner, o.id, domain)
	code, out := e.admin(t, "/v1/admin/service-accounts", e.root, map[string]any{"name": name + "-hr", "org_id": o.id})
	if code != 201 {
		t.Fatalf("service account: %d %v", code, out)
	}
	o.account = out["id"].(string)
	if code, out = e.admin(t, "/v1/admin/service-accounts/"+o.account+"/credentials", e.root, map[string]any{"type": "api_key"}); code != 201 {
		t.Fatalf("api key: %d %v", code, out)
	}
	o.key = out["secret"].(string)
	if len(perms) > 0 {
		o.grant(t, "hr", "service_account", o.account, perms...)
	}
	return o
}

// grant は Org の owner が、独自のロールを作って付与する。
func (o scimOrg) grant(t *testing.T, name, typ, principal string, perms ...string) {
	t.Helper()
	code, out := o.e.mePost(t, o.owner, "/v1/me/orgs/"+o.id+"/roles", map[string]any{"name": name, "permissions": perms})
	if code != 201 {
		t.Fatalf("role: %d %v", code, out)
	}
	if code, out := o.e.mePost(t, o.owner, "/v1/me/orgs/"+o.id+"/role-bindings", map[string]any{"role": out["id"], "principal_type": typ, "principal_id": principal}); code != 201 {
		t.Fatalf("bind: %d %v", code, out)
	}
}

func (o scimOrg) do(t *testing.T, method, path string, body any) (int, map[string]any) {
	t.Helper()
	return o.e.scimDo(t, method, path, o.key, body)
}

func (e scimEnv) scimDo(t *testing.T, method, path, bearer string, body any) (int, map[string]any) {
	t.Helper()
	w := e.loginEnv.do(t, e.a.PublicHandler(), method, scimPrefix+path, body, "Authorization", "Bearer "+bearer)
	out := map[string]any{}
	if w.Body.Len() > 0 {
		if ct := w.Header().Get("Content-Type"); ct != "application/scim+json" {
			t.Fatalf("%s %s: content type %q: %s", method, path, ct, w.Body)
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, out
}

func (o scimOrg) must(t *testing.T, want int, method, path string, body any) map[string]any {
	t.Helper()
	code, out := o.do(t, method, path, body)
	if code != want {
		t.Fatalf("%s %s: %d %v, want %d", method, path, code, out, want)
	}
	return out
}

func (o scimOrg) hire(t *testing.T, email string) string {
	t.Helper()
	return o.must(t, 201, "POST", "/Users", map[string]any{"schemas": []string{scimUserURN}, "userName": email})["id"].(string)
}

func (o scimOrg) newGroup(t *testing.T, name string, members ...string) string {
	t.Helper()
	return o.must(t, 201, "POST", "/Groups", map[string]any{"schemas": []string{scimGroupURN}, "displayName": name, "members": scimMembers(members...)})["id"].(string)
}

func scimMembers(ids ...string) []map[string]any {
	out := []map[string]any{}
	for _, id := range ids {
		out = append(out, map[string]any{"value": id})
	}
	return out
}

func scimPatch(ops ...map[string]any) map[string]any {
	return map[string]any{"schemas": []string{scimPatchURN}, "Operations": ops}
}

func memberValues(g map[string]any) []string {
	out := []string{}
	for _, m := range g["members"].([]any) {
		out = append(out, m.(map[string]any)["value"].(string))
	}
	slices.Sort(out)
	return out
}

func TestSCIMOff(t *testing.T) {
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.OrgManagedUsers)
	if w := l.do(t, l.a.PublicHandler(), "GET", scimPrefix+"/Users", nil, "Authorization", "Bearer x"); w.Code != 404 {
		t.Fatalf("while off: %d", w.Code)
	}
}

// 入社 → 異動 → 退職が authz:check の結果に効く。
func TestSCIMJoinerMoverLeaver(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision, role.PermOrgGroups)
	_, checker := e.operator(t, "app@example.com", role.RealmAdmin)
	can := func(user, action string) bool { t.Helper(); return e.adminCheck(t, checker, user, action, acme.id) }

	if code, out := e.admin(t, "/v1/admin/permission-catalogs", e.root, map[string]any{"prefix": "work", "display_name": "Work",
		"permissions": []map[string]any{{"name": "work.deal:write"}, {"name": "work.entry:write"}}}); code != 201 {
		t.Fatalf("catalog: %d %v", code, out)
	}
	sales, finance := acme.newGroup(t, "Sales"), acme.newGroup(t, "Finance")
	acme.grant(t, "seller", "group", sales, "work.deal:write")
	acme.grant(t, "accountant", "group", finance, "work.entry:write")

	// 入社。氏名などは受け取っても保存しない。
	out := acme.must(t, 201, "POST", "/Users", map[string]any{"schemas": []string{scimUserURN, "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"},
		"userName": "Pat@Acme.example", "externalId": "E-001", "active": true, "name": map[string]any{"familyName": "Doe"},
		"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": map[string]any{"department": "Sales"}})
	pat := out["id"].(string)
	if out["userName"] != "pat@acme.example" || out["externalId"] != "E-001" || out["active"] != true || out["name"] != nil ||
		!strings.HasSuffix(out["meta"].(map[string]any)["location"].(string), "/scim/v2/Users/"+pat) {
		t.Fatalf("created: %v", out)
	}
	if ev := e.lastAudit(t, "org.member.provisioned"); ev.Actor.Type != "service_account" || ev.Actor.ID != acme.account || ev.OrgID != acme.id || strings.Contains(fmt.Sprint(ev.Details), "E-001") {
		t.Fatalf("audit: %+v", ev)
	}
	if can(pat, "work.deal:write") {
		t.Fatal("allowed before joining the group")
	}
	acme.must(t, 200, "PATCH", "/Groups/"+sales, scimPatch(map[string]any{"op": "add", "path": "members", "value": scimMembers(pat)}))
	if !can(pat, "work.deal:write") || can(pat, "work.entry:write") {
		t.Fatal("after joining Sales")
	}
	// 作られた人は、メールの確認でログインでき、Org に入れる。
	_, cookie := e.login(t, "pat@acme.example")
	if got := e.myOrgEntry(t, cookie, acme.id); got["role"] != "member" {
		t.Fatalf("my org: %v", got)
	}

	// 異動。
	acme.must(t, 200, "PATCH", "/Groups/"+sales, scimPatch(map[string]any{"op": "remove", "path": `members[value eq "` + pat + `"]`}))
	g := acme.must(t, 200, "PUT", "/Groups/"+finance, map[string]any{"schemas": []string{scimGroupURN}, "displayName": "Finance", "members": scimMembers(pat)})
	if !slices.Equal(memberValues(g), []string{pat}) || can(pat, "work.deal:write") || !can(pat, "work.entry:write") {
		t.Fatalf("after the transfer: %v", g)
	}

	// 休職・退職（無効化）。Entra ID の形の文字列の真偽値も受ける。2回送っても同じ。
	for range 2 {
		if out := acme.must(t, 200, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "Replace", "path": "active", "value": "False"})); out["active"] != false {
			t.Fatalf("deactivated: %v", out)
		}
	}
	if can(pat, "work.entry:write") {
		t.Fatal("allowed after deactivation")
	}
	if n := len(e.auditOf(t, "membership.suspended")); n != 1 {
		t.Fatalf("suspended %d times", n)
	}
	// 復職。その後もう一度止められる。
	if out := acme.must(t, 200, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "value": map[string]any{"active": true}})); out["active"] != true || !can(pat, "work.entry:write") {
		t.Fatalf("reactivated: %v", out)
	}
	if out := acme.must(t, 200, "PUT", "/Users/"+pat, map[string]any{"schemas": []string{scimUserURN}, "userName": "pat@acme.example", "active": false}); out["active"] != false || out["externalId"] != "E-001" || can(pat, "work.entry:write") {
		t.Fatalf("deactivated again: %v", out)
	}

	// 削除。個人ユーザーに戻り、SCIM からは見えない。
	acme.must(t, 204, "DELETE", "/Users/"+pat, nil)
	acme.must(t, 404, "GET", "/Users/"+pat, nil)
	acme.must(t, 404, "DELETE", "/Users/"+pat, nil)
	if g := acme.must(t, 200, "GET", "/Groups/"+finance, nil); len(memberValues(g)) != 0 || can(pat, "work.entry:write") {
		t.Fatalf("after deletion: %v", g)
	}
	// 個人ユーザーは黙って取り込まない（戻すには招待する）。
	if out := acme.must(t, 409, "POST", "/Users", map[string]any{"schemas": []string{scimUserURN}, "userName": "pat@acme.example"}); out["scimType"] != "uniqueness" {
		t.Fatalf("rehire: %v", out)
	}
	// 招き直せば、SCIM の停止は残っていない。
	if code, out := e.invite(t, acme.owner, acme.id, "pat@acme.example", "member"); code != 201 {
		t.Fatalf("invite: %d %v", code, out)
	}
	_, token := e.claimToken(t)
	_, cookie = e.login(t, "pat@acme.example")
	if code, out := e.accept(t, cookie, token); code != 200 {
		t.Fatalf("accept: %d %v", code, out)
	}
	if code, out, _ := e.post(t, cookie, "/v1/me/orgs/"+acme.id+":switch", nil); code != 200 {
		t.Fatalf("switch after the invitation: %d %v", code, out)
	}
}

// 別の Org のユーザーと Group は、見えず、変えられず、所属にも入れられない。
func TestSCIMOrgIsolation(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision, role.PermOrgGroups)
	beta := e.org(t, "Beta", "beta.example", role.PermOrgProvision, role.PermOrgGroups)
	pat, kim := acme.hire(t, "pat@acme.example"), beta.hire(t, "kim@beta.example")
	sales, betaGroup := acme.newGroup(t, "Sales", pat), beta.newGroup(t, "Sales", kim)

	for _, path := range []string{"/Users/" + pat, "/Groups/" + sales} {
		schema := map[string]any{"schemas": []string{scimUserURN}, "userName": "pat@acme.example", "active": false}
		if strings.HasPrefix(path, "/Groups") {
			schema = map[string]any{"schemas": []string{scimGroupURN}, "displayName": "Taken", "members": scimMembers()}
		}
		beta.must(t, 404, "GET", path, nil)
		beta.must(t, 404, "PUT", path, schema)
		beta.must(t, 404, "PATCH", path, scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}))
		beta.must(t, 404, "DELETE", path, nil)
	}
	for _, q := range []string{`/Users?filter=userName+eq+"pat@acme.example"`, `/Users?filter=id+eq+"` + pat + `"`, `/Groups?filter=id+eq+"` + sales + `"`} {
		if out := beta.must(t, 200, "GET", q, nil); out["totalResults"] != 0.0 {
			t.Fatalf("%s: %v", q, out)
		}
	}
	for _, kind := range []string{"/Users", "/Groups"} {
		if out := beta.must(t, 200, "GET", kind, nil); out["totalResults"] != 1.0 {
			t.Fatalf("%s: %v", kind, out)
		}
	}
	if out := beta.must(t, 400, "PATCH", "/Groups/"+betaGroup, scimPatch(map[string]any{"op": "add", "path": "members", "value": scimMembers(pat)})); out["scimType"] != "invalidValue" {
		t.Fatalf("add another org's user: %v", out)
	}
}

// 証明していないドメインと、ほかの人のアドレスは断る。
func TestSCIMAddresses(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision)
	e.org(t, "Beta", "beta.example")
	e.login(t, "solo@acme.example") // 個人ユーザー
	create := func(want int, typ string, body map[string]any) {
		t.Helper()
		body["schemas"] = []string{scimUserURN}
		if out := acme.must(t, want, "POST", "/Users", body); out["scimType"] != typ || out["status"] != fmt.Sprint(want) {
			t.Fatalf("%v: %v", body, out)
		}
	}
	for _, u := range []string{"pat@other.example", "pat@beta.example", "pat@sub.acme.example", "pat", ""} {
		create(400, "invalidValue", map[string]any{"userName": u})
	}
	create(409, "uniqueness", map[string]any{"userName": "solo@acme.example"})
	pat := acme.must(t, 201, "POST", "/Users", map[string]any{"schemas": []string{scimUserURN}, "userName": "pat@acme.example", "externalId": "E1"})["id"].(string)
	create(409, "uniqueness", map[string]any{"userName": "pat@acme.example"})
	create(409, "uniqueness", map[string]any{"userName": "sam@acme.example", "externalId": "E1"})
	// 途中で失敗した作成は残らない。
	if out := acme.must(t, 200, "GET", `/Users?filter=userName+eq+"sam@acme.example"`, nil); out["totalResults"] != 0.0 {
		t.Fatalf("left behind: %v", out)
	}
	acme.hire(t, "sam@acme.example")
	// userName は変えられない。
	if out := acme.must(t, 400, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "path": "userName", "value": "new@acme.example"})); out["scimType"] != "mutability" {
		t.Fatalf("rename: %v", out)
	}
	acme.must(t, 200, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "value": map[string]any{"userName": "PAT@acme.example", "externalId": "E2"}}))
	if out := acme.must(t, 200, "GET", `/Users?filter=externalId+eq+"E2"`, nil); out["totalResults"] != 1.0 {
		t.Fatalf("by externalId: %v", out)
	}
}

// 権限の無い・Org のものでないサービスアカウントは断る。
func TestSCIMAuthorization(t *testing.T) {
	e := newSCIMEnv(t, feature.DPoP)
	none := e.org(t, "None", "none.example")
	if code, out := none.do(t, "GET", "/Users", nil); code != 403 || out["detail"] != "permission_denied" {
		t.Fatalf("without a role: %d %v", code, out)
	}
	for _, bearer := range []string{"sak_bogus", none.owner, ""} {
		if code, _ := e.scimDo(t, "GET", "/Users", bearer, nil); code != 401 {
			t.Fatalf("bearer %q: %d", bearer, code)
		}
	}
	// realm のサービスアカウントは、realm:owner でも使えない（Org が決まらない）。
	sa, secret := e.serviceAccountSecret(t, e.root, "realm-bot")
	if code, out := e.admin(t, "/v1/admin/role-bindings", e.root, map[string]any{"role": role.RealmOwner, "principal_type": "service_account", "principal_id": sa}); code != 201 {
		t.Fatalf("bind: %d %v", code, out)
	}
	_, tok := e.token(t, url.Values{"grant_type": {"client_credentials"}}, sa+":"+secret)
	if code, out := e.scimDo(t, "GET", "/Users", tok["access_token"].(string), nil); code != 403 {
		t.Fatalf("realm service account: %d %v", code, out)
	}

	// org:provision だけでは Group を扱えない。
	hr := e.org(t, "HR", "hr.example", role.PermOrgProvision)
	pat := hr.hire(t, "pat@hr.example")
	hr.must(t, 403, "POST", "/Groups", map[string]any{"schemas": []string{scimGroupURN}, "displayName": "Sales"})

	// 持っていない IAM の権限の付いた Group には、人を入れられない（権限の昇格を防ぐ）。
	full := e.org(t, "Full", "full.example", role.PermOrgProvision, role.PermOrgGroups)
	kim := full.hire(t, "kim@full.example")
	admins := full.newGroup(t, "Admins")
	full.grant(t, "settings", "group", admins, role.PermOrgSettings)
	add := scimPatch(map[string]any{"op": "add", "path": "members", "value": scimMembers(kim)})
	full.must(t, 403, "PATCH", "/Groups/"+admins, add)
	if g := full.must(t, 200, "GET", "/Groups/"+admins, nil); len(memberValues(g)) != 0 {
		t.Fatalf("escalated: %v", g)
	}

	// owner は止められず、外せない。
	e.setOrgRole(t, hr.id, pat, port.OrgOwner)
	if out := hr.must(t, 403, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "path": "active", "value": false})); out["detail"] != "owner_protected" {
		t.Fatalf("deactivate an owner: %v", out)
	}
	hr.must(t, 403, "DELETE", "/Users/"+pat, nil)

	// DPoP に結び付けたのでない API キーを DPoP の方式で示しても通らない。
	k := dpoptest.NewKey(t)
	w := e.do(t, e.a.PublicHandler(), "GET", scimPrefix+"/Users", nil, "Authorization", "DPoP "+hr.key, "DPoP", e.proof(t, k, "GET", "https://iam.example/scim/v2/Users", hr.key, ""))
	if w.Code != 401 {
		t.Fatalf("api key with the DPoP scheme: %d", w.Code)
	}
	// 止めたサービスアカウントは使えない。
	if code, out := e.admin(t, "/v1/admin/service-accounts/"+hr.account+"/suspensions", e.root, map[string]any{"category": "security_risk", "reason": "leaked"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	hr.must(t, 401, "GET", "/Users", nil)
}

func (l *loginEnv) setOrgRole(t *testing.T, orgID, userID string, r port.OrgRole) {
	t.Helper()
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, orgID)
		if err != nil {
			return err
		}
		u, err := tx.Users().GetByPublicID(ctx, l.a.realm.ID, userID)
		if err != nil {
			return err
		}
		m, err := tx.Memberships().GetByUserOrg(ctx, l.a.realm.ID, u.ID, o.ID)
		if err != nil {
			return err
		}
		m.Role = r
		return tx.Memberships().Update(ctx, m)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// 管理者の停止には触れず、管理者の作った Group と、SCIM で作っていないメンバーは見せない。
func TestSCIMLeavesOthersAlone(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision, role.PermOrgGroups)
	pat := acme.hire(t, "pat@acme.example")

	// Org の管理者が止めた人は、SCIM で有効にしても止まったまま。
	member := "/v1/me/orgs/" + acme.id + "/members/" + e.membershipOf(t, acme.owner, acme.id, pat)
	if code, out := e.mePost(t, acme.owner, member+"/suspensions", map[string]any{"category": "customer_request", "reason": "investigation"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if out := acme.must(t, 200, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "path": "active", "value": true})); out["active"] != false {
		t.Fatalf("lifted the admin's suspension: %v", out)
	}

	// 手で作った Group と同じ名前は作れず、SCIM からは見えない。
	code, out := e.mePost(t, acme.owner, "/v1/me/orgs/"+acme.id+"/groups", map[string]any{"name": "Board"})
	if code != 201 {
		t.Fatalf("group: %d %v", code, out)
	}
	acme.must(t, 404, "GET", "/Groups/"+out["id"].(string), nil)
	acme.must(t, 404, "DELETE", "/Groups/"+out["id"].(string), nil)
	if out := acme.must(t, 409, "POST", "/Groups", map[string]any{"schemas": []string{scimGroupURN}, "displayName": "Board"}); out["scimType"] != "uniqueness" {
		t.Fatalf("same name: %v", out)
	}
	if out := acme.must(t, 200, "GET", `/Groups?filter=displayName+eq+"Board"`, nil); out["totalResults"] != 0.0 {
		t.Fatalf("hand-made group is visible: %v", out)
	}

	// SCIM の Group に手で足した人は、SCIM の members の置き換えで外れない。
	sales := acme.newGroup(t, "Sales")
	bossID := e.userID(t, "boss@acme.example")
	if code, out := e.mePost(t, acme.owner, "/v1/me/orgs/"+acme.id+"/groups/"+sales+"/members", map[string]any{"principal_type": "user", "principal_id": bossID}); code != 204 {
		t.Fatalf("add by hand: %d %v", code, out)
	}
	if g := acme.must(t, 200, "PATCH", "/Groups/"+sales, scimPatch(map[string]any{"op": "replace", "path": "members", "value": scimMembers()})); len(memberValues(g)) != 0 {
		t.Fatalf("members: %v", g)
	}
	_, ms := e.meDo(t, "GET", acme.owner, "/v1/me/orgs/"+acme.id+"/groups/"+sales+"/members", nil)
	if len(ms["members"].([]any)) != 1 {
		t.Fatalf("hand-added member: %v", ms)
	}

	// 名前の変更、externalId、所属を付けない取得、削除。
	acme.must(t, 200, "PATCH", "/Groups/"+sales, scimPatch(map[string]any{"op": "replace", "value": map[string]any{"displayName": "Sales East", "externalId": "D-1"}}))
	if out := acme.must(t, 200, "GET", `/Groups?filter=displayName+eq+"Sales%20East"&excludedAttributes=members`, nil); out["totalResults"] != 1.0 ||
		out["Resources"].([]any)[0].(map[string]any)["members"] != nil {
		t.Fatalf("by name: %v", out)
	}
	// 管理者が消した Group は、SCIM からも消える。
	if code, out := e.mePost(t, acme.owner, "/v1/me/orgs/"+acme.id+"/groups/"+sales+":delete", nil); code >= 300 {
		t.Fatalf("delete by hand: %d %v", code, out)
	}
	if out := acme.must(t, 200, "GET", "/Groups", nil); out["totalResults"] != 0.0 {
		t.Fatalf("after deletion by hand: %v", out)
	}
	// 管理を手放した人は、SCIM からは見えなくなる。
	if code, out := e.mePost(t, acme.owner, member+":release-management", nil); code >= 300 {
		t.Fatalf("release: %d %v", code, out)
	}
	acme.must(t, 404, "GET", "/Users/"+pat, nil)
}

// 既にいる管理ユーザーは引き取る。
func TestSCIMAdoptsManagedUser(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision)
	cookie := e.joinOrg(t, acme.owner, acme.id, "pat@acme.example")
	body := map[string]any{"schemas": []string{scimUserURN}, "userName": "pat@acme.example"}
	acme.must(t, 409, "POST", "/Users", body) // まだ個人ユーザー
	member := "/v1/me/orgs/" + acme.id + "/members/" + e.myOrgEntry(t, cookie, acme.id)["membership_id"].(string)
	if code, out := e.mePost(t, acme.owner, member+":request-management", nil); code != 204 {
		t.Fatalf("request: %d %v", code, out)
	}
	if code, out := e.mePost(t, cookie, "/v1/me/orgs/"+acme.id+":accept-management", nil); code >= 300 {
		t.Fatalf("accept: %d %v", code, out)
	}
	out := acme.must(t, 201, "POST", "/Users", body)
	if out["id"] != e.userID(t, "pat@acme.example") || out["active"] != true {
		t.Fatalf("adopted: %v", out)
	}
	acme.must(t, 409, "POST", "/Users", body)
}

func TestSCIMListAndDiscovery(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision)
	for i := range 3 {
		acme.hire(t, fmt.Sprintf("u%d@acme.example", i))
	}
	seen := map[string]bool{}
	for start := 1; start <= 3; start += 2 {
		out := acme.must(t, 200, "GET", fmt.Sprintf("/Users?startIndex=%d&count=2", start), nil)
		if out["totalResults"] != 3.0 || out["startIndex"] != float64(start) {
			t.Fatalf("page %d: %v", start, out)
		}
		for _, r := range out["Resources"].([]any) {
			seen[r.(map[string]any)["userName"].(string)] = true
		}
	}
	if len(seen) != 3 {
		t.Fatalf("pages: %v", seen)
	}
	if out := acme.must(t, 200, "GET", "/Users?startIndex=9&count=0", nil); out["totalResults"] != 3.0 || len(out["Resources"].([]any)) != 0 {
		t.Fatalf("beyond the end: %v", out)
	}
	for _, q := range []string{"/Users?count=x", `/Users?filter=userName+co+"u"`, `/Users?filter=name.familyName+eq+"u"`, `/Users?filter=active+eq+true`} {
		acme.must(t, 400, "GET", q, nil)
	}
	if out := acme.must(t, 200, "GET", "/ServiceProviderConfig", nil); out["patch"].(map[string]any)["supported"] != true {
		t.Fatalf("config: %v", out)
	}
	if out := acme.must(t, 200, "GET", "/ResourceTypes", nil); out["totalResults"] != 2.0 {
		t.Fatalf("types: %v", out)
	}
	if out := acme.must(t, 200, "GET", "/Schemas/"+scimUserURN, nil); out["name"] != "User" {
		t.Fatalf("schema: %v", out)
	}
	acme.must(t, 404, "GET", "/Schemas/none", nil)
	acme.must(t, 404, "GET", "/Bulk", nil)
}

// Org を消すと対応も消える。フィーチャーを無効にすると、対応だけを片付ける。
func TestSCIMCleanup(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision, role.PermOrgGroups)
	beta := e.org(t, "Beta", "beta.example", role.PermOrgProvision, role.PermOrgGroups)
	acme.newGroup(t, "Sales", acme.hire(t, "pat@acme.example"))
	beta.newGroup(t, "Sales", beta.hire(t, "kim@beta.example"))
	count := func() int {
		t.Helper()
		var n int
		if err := e.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
			var err error
			n, err = tx.SCIMResources().CountAll(ctx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 4 {
		t.Fatalf("before: %d", count())
	}
	if code, out := e.admin(t, "/v1/admin/orgs/"+acme.id+":delete", e.root, map[string]any{"immediate": true}); code >= 300 {
		t.Fatalf("delete org: %d %v", code, out)
	}
	if count() != 2 {
		t.Fatalf("after deleting an org: %d", count())
	}
	res, err := e.a.DisableFeature(context.Background(), feature.SCIM, true)
	if err != nil || !res.Done || res.Purged != 2 || count() != 0 {
		t.Fatalf("disable: %+v, %v", res, err)
	}
}
