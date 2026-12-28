package app

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// データがある状態でのフィーチャーの有効化・無効化（design.md 11.12、roadmap M6 の完了条件）。

// allFeaturesEnv はすべてのフィーチャーを設定で有効にした構成（空の DB なので台帳でも active になる）。
func allFeaturesEnv(t *testing.T) *loginEnv {
	t.Helper()
	return allFeaturesEnvWithout(t, "")
}

// allFeaturesEnvWithout は、dependency に依存するフィーチャー（Requires）をバイナリから外した全部入り（dependency だけを
// 無効にして起動し直す確かめに使う）。dependency が空なら全部入り。
func allFeaturesEnvWithout(t *testing.T, dependency string) *loginEnv {
	t.Helper()
	binary := dependentsRemoved(dependency)
	return newLoginEnvWith(t, func(c *config.Config) {
		c.Realm.VerifiedVia = []string{"code", "oauth_provider", "admin", "invitation"}
		c.Realm.OrgDeletionGrace = 0
		names := []string{}
		for _, f := range binary {
			names = append(names, f.Name)
		}
		c.Features = &names
		c.Security.Password.Argon2 = config.Argon2{MemoryKiB: 8, Iterations: 1, Parallelism: 1}
	}, binary)
}

// dependentsRemoved は登録したフィーチャーから、dependency に依存するものを外す。
func dependentsRemoved(dependency string) []feature.Feature {
	out := []feature.Feature{}
	for _, f := range feature.Registered() {
		if dependency == "" || !slices.Contains(f.Requires, dependency) {
			out = append(out, f)
		}
	}
	return out
}

// restart は同じ Storage で、設定のフィーチャーとバイナリを変えて起動し直す。
func (l *loginEnv) restart(t *testing.T, enabled []string, binary []feature.Feature) (*App, error) {
	t.Helper()
	cfg := l.e.cfg
	cfg.Features = &enabled
	a, err := New(context.Background(), cfg, l.e.deps, binary)
	if err == nil {
		l.a = a
	}
	return a, err
}

func without(fs []feature.Feature, names ...string) []feature.Feature {
	var out []feature.Feature
	for _, f := range fs {
		if !slices.Contains(names, f.Name) {
			out = append(out, f)
		}
	}
	return out
}

func names(fs []feature.Feature) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Name)
	}
	return out
}

func (l *loginEnv) ledgerState(t *testing.T, name string) port.FeatureState {
	t.Helper()
	var st port.FeatureState
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		rs, err := tx.Features().List(ctx)
		for _, r := range rs {
			if r.Feature == name {
				st = r.State
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// disableWithData は、データがある間は disabling に留まり、片付ければ台帳から消え、そのフィーチャーを含まないバイナリで起動できることを確かめる。
func disableWithData(t *testing.T, l *loginEnv, name string, remaining int) {
	t.Helper()
	ctx := context.Background()
	all := dependentsRemoved(name)
	// 台帳にある間は、含まないバイナリでは起動できない。
	if _, err := New(ctx, l.e.cfg, l.e.deps, without(all, name)); !errors.Is(err, feature.ErrLedgerMismatch) {
		t.Fatalf("%s: start without the feature while active: %v", name, err)
	}
	res, err := l.a.DisableFeature(ctx, name, false)
	if err != nil || res.Done || res.Remaining != remaining {
		t.Fatalf("%s: disable = %+v, %v", name, res, err)
	}
	if st := l.ledgerState(t, name); st != port.FeatureDisabling {
		t.Fatalf("%s: ledger = %q", name, st)
	}
	// disabling の間は、設定で有効でも動かさない（書き込まない）。
	if a, err := l.restart(t, names(all), all); err != nil || a.plan.IsActive(name) {
		t.Fatalf("%s: restart while disabling: active=%v, %v", name, err == nil && a.plan.IsActive(name), err)
	}
	res, err = l.a.DisableFeature(ctx, name, true)
	if err != nil || !res.Done || res.Purged != remaining || res.Remaining != 0 {
		t.Fatalf("%s: disable with purge = %+v, %v", name, res, err)
	}
	if st := l.ledgerState(t, name); st != "" {
		t.Fatalf("%s: ledger after disable = %q", name, st)
	}
	if _, err := l.restart(t, names(without(all, name)), without(all, name)); err != nil {
		t.Fatalf("%s: start without the feature after disable: %v", name, err)
	}
}

func TestDisablePasswordWithData(t *testing.T) {
	l := allFeaturesEnvWithout(t, feature.Password)
	_, cookie := l.login(t, "pat@example.com")
	if status, res := l.mePost(t, cookie, "/v1/me/password:set", map[string]string{"password": "a long and memorable passphrase"}); status != 204 {
		t.Fatalf("set: %d %v", status, res)
	}
	disableWithData(t, l, feature.Password, 1)
	// メールでのログインは続けられる。もう一度有効にすれば、パスワードを設定し直せる。
	_, cookie = l.login(t, "pat@example.com")
	all := dependentsRemoved(feature.Password)
	if _, err := l.restart(t, names(all), all); err != nil {
		t.Fatal(err)
	}
	if changed, err := l.a.EnableFeature(context.Background(), feature.Password); err != nil || !changed {
		t.Fatalf("enable again = %v, %v", changed, err)
	}
	if _, err := l.restart(t, names(all), all); err != nil || l.a.password == nil {
		t.Fatalf("restart after enable: %v", err)
	}
	if status, _, _ := l.passwordLogin(t, "pat@example.com", "a long and memorable passphrase"); status == 200 {
		t.Fatal("purged password still works")
	}
	if status, res := l.mePost(t, cookie, "/v1/me/password:set", map[string]string{"password": "another long passphrase here"}); status != 204 {
		t.Fatalf("set again: %d %v", status, res)
	}
}

func TestDisableQuotaWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	_, owner := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, owner, "Acme")
	_, op := l.operator(t, "ops@example.com", role.RealmAdmin)
	for _, n := range []int{5, 2} {
		if status, out := l.admin(t, "/v1/admin/orgs/"+acme+"/quota/grants", op, map[string]any{"key": "members", "kind": "addon", "quantity": n}); status != 201 {
			t.Fatalf("grant: %d %v", status, out)
		}
	}
	disableWithData(t, l, feature.Quota, 2)
}

func TestDisableOrgLoginPolicyWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	_, owner := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, owner, "Acme")
	if code, out := l.putSettings(t, owner, acme, map[string]any{"idle_timeout_seconds": 3600, "login_policy": map[string]any{"membership_email_domains": []string{"acme.example"}}}); code != 200 {
		t.Fatalf("put: %d %v", code, out)
	}
	disableWithData(t, l, feature.OrgLoginPolicy, 1)
	// ポリシーだけを外し、ほかの設定は残す。
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, acme)
		if err != nil {
			return err
		}
		st, err := org.SettingsOf(o)
		if err != nil || st.LoginPolicy != nil || st.IdleTimeout == nil {
			t.Fatalf("settings after purge = %+v, %v", st, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// acr の無効化はログインポリシーの min_aal だけを外す（ADR 0093）。ほかの項目は残す。
func TestDisableACRWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	_, owner := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, owner, "Acme")
	if code, out := l.putSettings(t, owner, acme, map[string]any{"login_policy": map[string]any{"min_aal": 2, "require_passkey": true}}); code != 200 {
		t.Fatalf("put: %d %v", code, out)
	}
	disableWithData(t, l, feature.ACR, 1)
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, acme)
		if err != nil {
			return err
		}
		st, err := org.SettingsOf(o)
		if err != nil || st.LoginPolicy == nil || st.LoginPolicy.MinAAL != 0 || !st.LoginPolicy.RequirePasskey {
			t.Fatalf("settings after purge = %+v, %v", st.LoginPolicy, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestDisableWarningsHasNoData(t *testing.T) {
	l := allFeaturesEnv(t)
	l.login(t, "pat@example.com")
	res, err := l.a.DisableFeature(context.Background(), feature.Warnings, false)
	if err != nil || !res.Done {
		t.Fatalf("disable = %+v, %v", res, err)
	}
	all := feature.Registered()
	if _, err := l.restart(t, names(without(all, feature.Warnings)), without(all, feature.Warnings)); err != nil {
		t.Fatal(err)
	}
	l.login(t, "pat@example.com")
}

// org は依存するフィーチャーを先に無効にし、共有 Org を運営者が削除してから無効にする。個人 Org は残し、再び有効にしたときに使う。
func TestDisableOrgWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	ctx := context.Background()
	_, owner := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, owner, "Acme")
	personal := l.activeOrgPublic(t, owner)
	if _, err := l.a.DisableFeature(ctx, feature.Org, false); !errors.Is(err, ErrFeatureRequired) {
		t.Fatalf("disable org with dependents: %v", err)
	}
	for _, n := range []string{feature.SCIM, feature.AccessReview, feature.OrgServiceAccounts, feature.Quota, feature.OrgLoginPolicy, feature.OrgManagedUsers, feature.OrgHierarchy, feature.OrgAuditLog} {
		if res, err := l.a.DisableFeature(ctx, n, false); err != nil || !res.Done {
			t.Fatalf("disable %s = %+v, %v", n, res, err)
		}
	}
	res, err := l.a.DisableFeature(ctx, feature.Org, false)
	if err != nil || res.Done || res.Remaining != 1 || res.Hint == "" {
		t.Fatalf("disable org = %+v, %v", res, err)
	}
	if _, err := l.a.DisableFeature(ctx, feature.Org, true); err == nil {
		t.Fatal("purged shared Orgs")
	}
	_, admin := l.operator(t, "admin@example.com", role.RealmAdmin)
	if status, out := l.admin(t, "/v1/admin/orgs/"+acme+":delete", admin, map[string]bool{"immediate": true}); status != 200 {
		t.Fatalf("delete org: %d %v", status, out)
	}
	if res, err := l.a.DisableFeature(ctx, feature.Org, false); err != nil || !res.Done {
		t.Fatalf("disable org after deletion = %+v, %v", res, err)
	}
	rest := without(feature.Registered(), feature.Org, feature.Quota, feature.OrgLoginPolicy, feature.SCIM, feature.AccessReview, feature.OrgServiceAccounts, feature.OrgManagedUsers, feature.OrgHierarchy, feature.OrgAuditLog)
	if _, err := l.restart(t, names(rest), rest); err != nil {
		t.Fatal(err)
	}
	if l.a.orgs != nil {
		t.Fatal("org runs after disable")
	}
	l.login(t, "boss@acme.example")
	l.login(t, "new@example.com")

	all := feature.Registered()
	if _, err := l.restart(t, names(all), all); err != nil {
		t.Fatal(err)
	}
	if changed, err := l.a.EnableFeature(ctx, feature.Org); err != nil || !changed {
		t.Fatalf("enable org again = %v, %v", changed, err)
	}
	if _, err := l.restart(t, names(all), all); err != nil {
		t.Fatal(err)
	}
	_, cookie := l.login(t, "boss@acme.example")
	if got := l.activeOrgPublic(t, cookie); got != personal {
		t.Fatalf("personal org after re-enable = %s, want %s", got, personal)
	}
	_, cookie = l.login(t, "new@example.com")
	if l.activeOrg(t, cookie) == "" {
		t.Fatal("no personal org for the user created while org was disabled")
	}
}

// nested_groups は Group としての所属と閉包の行を消す。Group とユーザーの所属は残す。
func TestDisableNestedGroupsWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	_, owner := l.login(t, "boss@acme.example")
	acme := l.sharedOrg(t, owner, "Acme")
	base := "/v1/me/orgs/" + acme
	var ids []string
	for _, name := range []string{"all", "eng"} {
		code, body := l.meDo(t, "POST", owner, base+"/groups", map[string]any{"name": name})
		if code != 201 {
			t.Fatalf("create group: %d %v", code, body)
		}
		ids = append(ids, body["id"].(string))
	}
	if code, body := l.meDo(t, "POST", owner, base+"/groups/"+ids[0]+"/members", map[string]any{"principal_type": "group", "principal_id": ids[1]}); code != 204 {
		t.Fatalf("nest: %d %v", code, body)
	}
	disableWithData(t, l, feature.NestedGroups, 2)
	if code, body := l.meDo(t, "GET", owner, base+"/groups/"+ids[0]+"/members", nil); code != 200 || len(body["members"].([]any)) != 0 {
		t.Fatalf("members after purge: %d %v", code, body)
	}
}

// custom_attributes は値と定義を消す。
func TestDisableCustomAttributesWithData(t *testing.T) {
	l := allFeaturesEnvWithout(t, feature.CustomAttributes) // standard_claims は依存するので外す
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/attributes", map[string]any{"key": "tier", "type": "string"}); code != 201 {
		t.Fatalf("define: %d %v", code, out)
	}
	l.login(t, "pat@example.com")
	if code, out := l.adminDo(t, "PATCH", owner, "/v1/admin/users/"+l.userID(t, "pat@example.com")+"/attributes", map[string]any{"attributes": map[string]any{"tier": "gold"}}); code != 200 {
		t.Fatalf("write: %d %v", code, out)
	}
	disableWithData(t, l, feature.CustomAttributes, 2)
}

// 階層は葉から外すので、子を持つ Org は後の回に外れる（1回で外せなくても片付けを続ける）。
func TestDisableOrgHierarchyWithData(t *testing.T) {
	l := allFeaturesEnv(t)
	_, admin := l.operator(t, "admin@example.com", role.RealmAdmin)
	_, owner := l.login(t, "boss@acme.example")
	root := l.sharedOrg(t, owner, "Acme")
	mid := l.sharedOrg(t, owner, "Sales")
	leaf := l.sharedOrg(t, owner, "Sales East")
	for _, p := range [][2]string{{mid, root}, {leaf, mid}} {
		if code, out := l.adminDo(t, "POST", admin, "/v1/admin/orgs/"+p[0]+":set-parent", map[string]any{"parent_id": p[1]}); code != 200 {
			t.Fatalf("set parent: %d %v", code, out)
		}
	}
	disableWithData(t, l, feature.OrgHierarchy, 2)
}
