package app

import (
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
)

// 適用範囲を限った停止（ADR 0130）を HTTP で確かめる。

// TestScopedSuspensionClients は、連携先を範囲にした停止がその連携先の認可・トークンだけを止め、ログインとほかの連携先を
// 止めないことを確かめる。
func TestScopedSuspensionClients(t *testing.T) {
	l := newLoginEnvWith(t, withIssuer, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	pay := l.registerRP(t, owner, map[string]any{"token_endpoint_auth_method": "client_secret"})
	docs := l.registerRP(t, owner, map[string]any{"token_endpoint_auth_method": "client_secret"})

	code, _ := pay.login(t, "alice@example.com", nil)
	_, before := pay.exchange(t, code, nil)
	alice := l.userID(t, "alice@example.com")
	path := "/v1/admin/users/" + alice + "/suspensions"

	if status, out := l.admin(t, path, owner, map[string]any{"category": "security_risk", "reason": "x",
		"scope": map[string]any{"clients": []string{"cli_unknown"}}}); status != 400 || out["error"] != "invalid_scope" {
		t.Fatalf("unknown client: %d %v", status, out)
	}
	status, sp := l.admin(t, path, owner, map[string]any{"category": "security_risk", "reason": "外部スコア 82",
		"scope": map[string]any{"clients": []string{pay.clientID}}})
	if status != 201 || !reflect.DeepEqual(sp["scope"], map[string]any{"clients": []any{pay.clientID}}) {
		t.Fatalf("suspend: %d %v", status, sp)
	}

	// 発行済みのトークンは使えず、リフレッシュも新しい認可も出ない。
	if in := pay.introspect(t, before["access_token"].(string)); in["active"] != false {
		t.Fatalf("introspect after scoped suspension: %v", in)
	}
	if status, out := pay.refresh(t, before["refresh_token"].(string)); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("refresh after scoped suspension: %d %v", status, out)
	}
	code, _ = pay.login(t, "alice@example.com", nil)
	if status, out := pay.exchange(t, code, nil); status != 400 || out["error"] != "invalid_grant" {
		t.Fatalf("exchange after scoped suspension: %d %v", status, out)
	}

	// ログインとほかの連携先は止めない。
	if w := l.loginVerify(t, "alice@example.com"); w.Code != 200 {
		t.Fatalf("login with scoped suspension: %d %s", w.Code, w.Body)
	}
	code, _ = docs.login(t, "alice@example.com", nil)
	status, other := docs.exchange(t, code, nil)
	if status != 200 {
		t.Fatalf("other client: %d %v", status, other)
	}
	if in := docs.introspect(t, other["access_token"].(string)); in["active"] != true {
		t.Fatalf("other client introspect: %v", in)
	}

	// 解除すれば新しい認可は出る。停止をまたいだ認可は戻らない（全体の停止と同じ）。
	l.advance(time.Second)
	if status, out := l.admin(t, "/v1/admin/suspensions/"+sp["id"].(string)+":lift", owner, map[string]string{"reason": "誤検知"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}
	if in := pay.introspect(t, before["access_token"].(string)); in["active"] != false {
		t.Fatalf("grant across the suspension came back: %v", in)
	}
	code, _ = pay.login(t, "alice@example.com", nil)
	if status, out := pay.exchange(t, code, nil); status != 200 {
		t.Fatalf("exchange after lift: %d %v", status, out)
	}
}

// TestScopedSuspensionNamespaces は、名前空間を範囲にした停止が、その名前空間の操作の判定だけを拒否することを確かめる。
func TestScopedSuspensionNamespaces(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, admin := l.operator(t, "admin@example.com", role.RealmAdmin)
	support, _ := l.operator(t, "help@example.com", role.RealmSupport)
	path := "/v1/admin/users/" + support + "/suspensions"
	check := func(action string) map[string]any {
		t.Helper()
		code, out := l.admin(t, "/v1/admin/authz:check", owner, map[string]any{"principal_id": support, "action": action})
		if code != 200 {
			t.Fatalf("check %s: %d %v", action, code, out)
		}
		return out
	}
	if out := check("users:read"); out["allowed"] != true {
		t.Fatalf("before: %v", out)
	}

	if status, out := l.admin(t, path, admin, map[string]any{"category": "tos_violation", "reason": "x",
		"scope": map[string]any{"namespaces": []string{"Users"}}}); status != 400 || out["error"] != "invalid_scope" {
		t.Fatalf("bad namespace: %d %v", status, out)
	}
	status, sp := l.admin(t, path, admin, map[string]any{"category": "tos_violation", "reason": "x",
		"scope": map[string]any{"namespaces": []string{"users"}}})
	if status != 201 || !reflect.DeepEqual(sp["scope"], map[string]any{"namespaces": []any{"users"}}) {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	if out := check("users:read"); out["allowed"] != false || !reflect.DeepEqual(out["unmet"], []any{"locked"}) {
		t.Fatalf("locked namespace: %v", out)
	}
	if out := check("orgs:read"); out["allowed"] != true {
		t.Fatalf("other namespace: %v", out)
	}
	// 付与で許されない操作は、ロックの理由を返さない（権限の有無を漏らさない）。
	if out := check("users:delete"); out["allowed"] != false || out["unmet"] != nil {
		t.Fatalf("not granted: %v", out)
	}

	if status, out := l.admin(t, "/v1/admin/suspensions/"+sp["id"].(string)+":lift", admin, map[string]string{"reason": "対応済み"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}
	if out := check("users:read"); out["allowed"] != true {
		t.Fatalf("after lift: %v", out)
	}
}
