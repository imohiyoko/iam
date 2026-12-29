package app

import (
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
)

// Org の管理者は、自分の持たない realm の権限（運営者のロール）を持つ管理ユーザーを、ログインできなくする操作
// （Membership の停止・有効期間・アカウントの削除・SCIM の停止）の対象にできない。管理ユーザーは管理する Org に入れなければ
// ログインそのものができないので、Org の側からは realm の運営者を締め出せてしまうため。
func TestOrgCannotLockOutManagedOperator(t *testing.T) {
	e := newSCIMEnv(t)
	acme := e.org(t, "Acme", "acme.example", role.PermOrgProvision)
	pat := acme.hire(t, "pat@acme.example") // SCIM で作った管理ユーザー（公開 ID）
	code, out := e.admin(t, "/v1/admin/role-bindings", e.root, map[string]any{"role": role.RealmSupport, "principal_type": "user", "principal_id": pat})
	if code != 201 {
		t.Fatalf("grant realm role: %d %v", code, out)
	}
	binding := out["id"].(string)
	patM := e.membershipOf(t, acme.owner, acme.id, pat)
	member := "/v1/me/orgs/" + acme.id + "/members/" + patM

	if code, out := e.mePost(t, acme.owner, member+"/suspensions", map[string]string{"reason": "x"}); code != 409 || out["error"] != "target_is_operator" {
		t.Fatalf("suspend operator: %d %v", code, out)
	}
	until := e.a.deps.Clock.Now().Add(time.Hour).Format(time.RFC3339)
	if code, out := e.mePatch(t, acme.owner, member, map[string]any{"valid_until": until}); code != 409 || out["error"] != "target_is_operator" {
		t.Fatalf("validity of operator: %d %v", code, out)
	}
	if code, out := e.mePost(t, acme.owner, member+":delete-account", nil); code != 409 || out["error"] != "target_is_operator" {
		t.Fatalf("delete operator: %d %v", code, out)
	}
	if out := acme.must(t, 409, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "path": "active", "value": false})); out["detail"] != "target_is_operator" {
		t.Fatalf("scim deactivate operator: %v", out)
	}
	if out := acme.must(t, 409, "DELETE", "/Users/"+pat, nil); out["detail"] != "target_is_operator" {
		t.Fatalf("scim delete operator: %v", out)
	}
	// 停止の一覧は見られる。
	if code, _ := e.meDo(t, "GET", acme.owner, member+"/suspensions", nil); code != 200 {
		t.Fatalf("list suspensions: %d", code)
	}

	// 運営者のロールを外せば、今までどおり止められる。
	if code, _ := e.admin(t, "/v1/admin/role-bindings/"+binding+":delete", e.root, nil); code != 204 {
		t.Fatalf("revoke realm role: %d", code)
	}
	acme.must(t, 200, "PATCH", "/Users/"+pat, scimPatch(map[string]any{"op": "replace", "path": "active", "value": false}))
	if code, out := e.mePost(t, acme.owner, member+"/suspensions", map[string]string{"reason": "x"}); code != 201 {
		t.Fatalf("suspend member: %d %v", code, out)
	}
}
