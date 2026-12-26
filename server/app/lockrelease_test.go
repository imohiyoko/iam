package app

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/method/passkey/passkeytest"
	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/authz/role"
)

// 本人によるロック（停止）の解除（ADR 0130）を HTTP で確かめる。

func (l *loginEnv) flushNotes(t *testing.T) int {
	t.Helper()
	if _, err := l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	return l.notes.count()
}

func (l *loginEnv) completeRelease(t *testing.T, token string) (int, map[string]any) {
	t.Helper()
	w := l.do(t, l.a.PublicHandler(), "POST", "/v1/lock-release:complete", map[string]string{"token": token})
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("complete: %d %s", w.Code, w.Body)
	}
	return w.Code, out
}

// TestSelfReleaseByRequest は、本人からの依頼で解除のリンクが届き、リンクで全体の停止が外れることを確かめる。
func TestSelfReleaseByRequest(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	l.login(t, "alice@example.com")
	alice := l.userID(t, "alice@example.com")
	l.advance(time.Second)

	// 本人が解除できない停止では、依頼してもリンクは届かない。
	status, locked := l.admin(t, "/v1/admin/users/"+alice+"/suspensions", owner, map[string]any{"category": "security_risk", "reason": "外部スコア 90"})
	if status != 201 || locked["self_release"] != nil {
		t.Fatalf("suspend: %d %v", status, locked)
	}
	before := l.flushNotes(t)
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/lock-release:request", map[string]string{"email": "alice@example.com"}); w.Code != 202 {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	if l.flushNotes(t) != before {
		t.Fatal("link sent for a suspension without self_release")
	}
	l.advance(time.Second)
	if status, out := l.admin(t, "/v1/admin/suspensions/"+locked["id"].(string)+":lift", owner, map[string]string{"reason": "確認済み"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}

	if status, out := l.admin(t, "/v1/admin/users/"+alice+"/suspensions", owner, map[string]any{"category": "tos_violation", "reason": "x",
		"self_release": []string{"Bad"}}); status != 400 || out["error"] != "invalid_self_release" {
		t.Fatalf("bad trigger: %d %v", status, out)
	}
	status, sp := l.admin(t, "/v1/admin/users/"+alice+"/suspensions", owner, map[string]any{"category": "tos_violation", "reason": "外部スコア 70",
		"self_release": []string{"request", "request"}})
	if status != 201 || len(sp["self_release"].([]any)) != 1 {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	if w := l.loginVerify(t, "alice@example.com"); w.Code != 403 {
		t.Fatalf("login while suspended: %d %s", w.Code, w.Body)
	}

	// 知らないアドレスでも同じ応答で、何も送らない。
	before = l.flushNotes(t)
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/lock-release:request", map[string]string{"email": "nobody@example.com"}); w.Code != 202 {
		t.Fatalf("request for unknown: %d %s", w.Code, w.Body)
	}
	if l.flushNotes(t) != before {
		t.Fatal("link sent for an unknown address")
	}
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/lock-release:request", map[string]string{"email": "alice@example.com"}); w.Code != 202 {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	l.flushNotes(t)
	if n := l.notes.last(t); n.Type != notify.TypeLockRelease || n.Category != "tos_violation" || n.UserID != alice {
		t.Fatalf("notification: %+v", n)
	}
	to, token := l.claimToken(t)
	if to != "alice@example.com" {
		t.Fatalf("sent to %q", to)
	}

	if status, out := l.completeRelease(t, "nope"); status != 400 || out["error"] != "invalid_token" {
		t.Fatalf("bad token: %d %v", status, out)
	}
	if status, out := l.completeRelease(t, token); status != 200 || out["released"] != float64(1) {
		t.Fatalf("complete: %d %v", status, out)
	}
	if status, out := l.completeRelease(t, token); status != 400 || out["error"] != "invalid_token" {
		t.Fatalf("token reused: %d %v", status, out)
	}
	if w := l.loginVerify(t, "alice@example.com"); w.Code != 200 {
		t.Fatalf("login after release: %d %s", w.Code, w.Body)
	}
	var list struct {
		Suspensions []struct {
			ID         string `json:"id"`
			Active     bool   `json:"active"`
			LiftedBy   string `json:"lifted_by"`
			LiftReason string `json:"lift_reason"`
		} `json:"suspensions"`
	}
	if status := l.adminGet(t, "/v1/admin/users/"+alice+"/suspensions", owner, &list); status != 200 {
		t.Fatalf("list: %d", status)
	}
	last := list.Suspensions[len(list.Suspensions)-1]
	if last.ID != sp["id"] || last.Active || last.LiftedBy != alice || last.LiftReason != "self_release:request" {
		t.Fatalf("lifted: %+v", last)
	}
}

// TestSelfReleaseExternalTrigger は、連携先が知らせたきっかけで、停止より前に確認済みだったメールにだけリンクが届き、
// 運営者が先に解除していれば何も解除しないことを確かめる。
func TestSelfReleaseExternalTrigger(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "bob@example.com")
	bob := l.userID(t, "bob@example.com")
	l.advance(time.Second)
	path := "/v1/admin/users/" + bob + "/suspensions"
	status, sp := l.admin(t, path, owner, map[string]any{"category": "tos_violation", "reason": "規約の改定",
		"scope": map[string]any{"namespaces": []string{"payment"}}, "self_release": []string{"terms_accepted"}})
	if status != 201 {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	// 範囲を限った停止ではログインできるので、停止の後にメールを足せる。足したメールには送らない。
	l.advance(time.Second)
	if status, out := l.addEmail(t, cookie, "bob@new.example"); status != 200 {
		t.Fatalf("add email: %d %v", status, out)
	}

	trigger := "/v1/admin/users/" + bob + "/lock-release-triggers"
	if status, out := l.admin(t, trigger, owner, map[string]string{"trigger": "passkey_registered"}); status != 200 || out["sent"] != false {
		t.Fatalf("other trigger: %d %v", status, out)
	}
	before := l.flushNotes(t)
	if status, out := l.admin(t, trigger, owner, map[string]string{"trigger": "terms_accepted"}); status != 200 || out["sent"] != true {
		t.Fatalf("trigger: %d %v", status, out)
	}
	if got := l.flushNotes(t); got != before+1 {
		t.Fatalf("notifications: %d, want %d", got, before+1)
	}
	to, token := l.claimToken(t)
	if to != "bob@example.com" {
		t.Fatalf("sent to %q", to)
	}
	if status, out := l.admin(t, "/v1/admin/users/usr_unknown/lock-release-triggers", owner, map[string]string{"trigger": "terms_accepted"}); status != 404 {
		t.Fatalf("unknown user: %d %v", status, out)
	}

	// 運営者が先に解除したら、リンクを踏んでも何も解除しない。
	l.advance(time.Second)
	if status, out := l.admin(t, "/v1/admin/suspensions/"+sp["id"].(string)+":lift", owner, map[string]string{"reason": "同意を確認"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}
	if status, out := l.completeRelease(t, token); status != 200 || out["released"] != float64(0) {
		t.Fatalf("complete after lift: %d %v", status, out)
	}
}

// TestSelfReleaseByPasskey は、passkey の登録がきっかけになることを確かめる（範囲を限った停止ではログインできる）。
func TestSelfReleaseByPasskey(t *testing.T) {
	l := newPasskeyEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "carol@example.com")
	carol := l.userID(t, "carol@example.com")
	l.advance(time.Second)
	if status, sp := l.admin(t, "/v1/admin/users/"+carol+"/suspensions", owner, map[string]any{"category": "security_risk", "reason": "弱い認証",
		"scope": map[string]any{"namespaces": []string{"payment"}}, "self_release": []string{"passkey_registered"}}); status != 201 {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	before := l.flushNotes(t)
	if status, res := l.registerPasskey(t, cookie, passkeytest.New(passkeyOrigin), "Phone"); status != 200 {
		t.Fatalf("register: %d %v", status, res)
	}
	if l.flushNotes(t) != before+1 || l.notes.last(t).Type != notify.TypeLockRelease {
		t.Fatalf("no lock release link: %+v", l.notes.last(t))
	}
	_, token := l.claimToken(t)
	if status, out := l.completeRelease(t, token); status != 200 || out["released"] != float64(1) {
		t.Fatalf("complete: %d %v", status, out)
	}
}
