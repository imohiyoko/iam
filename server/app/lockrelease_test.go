package app

import (
	"context"
	"encoding/json"
	"slices"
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

// TestRemediationSession は、本人が解除できる全体のロックの間、ロックより前の passkey でログインすると、解除のきっかけ
// （passkey の登録）だけができるセッションになり、きっかけの後のリンクでロックが外れることを確かめる。
func TestRemediationSession(t *testing.T) {
	l := newPasskeyEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "dave@example.com")
	dave := l.userID(t, "dave@example.com")
	old := passkeytest.New(passkeyOrigin)
	if status, res := l.registerPasskey(t, cookie, old, "Laptop"); status != 200 {
		t.Fatalf("register: %d %v", status, res)
	}
	l.advance(time.Second)
	path := "/v1/admin/users/" + dave + "/suspensions"

	// 本人で外せないロックが1つでもあれば、今までどおりログインできない。
	status, hard := l.admin(t, path, owner, map[string]any{"category": "tos_violation", "reason": "x"})
	if status != 201 {
		t.Fatalf("suspend: %d %v", status, hard)
	}
	status, soft := l.admin(t, path, owner, map[string]any{"category": "security_risk", "reason": "弱い認証",
		"self_release": []string{"passkey_registered", "request"}})
	if status != 201 {
		t.Fatalf("suspend: %d %v", status, soft)
	}
	if status, res, _ := l.passkeyLogin(t, old); status != 403 {
		t.Fatalf("login with a hard lock: %d %v", status, res)
	}
	l.advance(time.Second)
	if status, out := l.admin(t, "/v1/admin/suspensions/"+hard["id"].(string)+":lift", owner, map[string]string{"reason": "確認済み"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}

	// メールのログインは今までどおり止める（ロックより前の認証情報かを確かめられる経路だけ）。
	if w := l.loginVerify(t, "dave@example.com"); w.Code != 403 {
		t.Fatalf("email login while locked: %d %s", w.Code, w.Body)
	}
	status, res, rc := l.passkeyLogin(t, old)
	if status != 200 || res["next"] != "remediation" || len(res["release_triggers"].([]any)) != 2 || rc == "" {
		t.Fatalf("remediation login: %d %v", status, res)
	}
	// メールの追加などはできない。
	if status, out := l.mePost(t, rc, "/v1/me/emails:start", map[string]string{"email": "evil@example.com"}); status != 401 {
		t.Fatalf("add email in remediation: %d %v", status, out)
	}
	before := l.flushNotes(t)
	phone := passkeytest.New(passkeyOrigin)
	if status, res := l.registerPasskey(t, rc, phone, "Phone"); status != 200 {
		t.Fatalf("register in remediation: %d %v", status, res)
	}
	if l.flushNotes(t) != before+1 || l.notes.last(t).Type != notify.TypeLockRelease {
		t.Fatalf("no lock release link: %+v", l.notes.last(t))
	}
	to, token := l.claimToken(t)
	if to != "dave@example.com" {
		t.Fatalf("sent to %q", to)
	}
	// ロックの後に登録した passkey では、解除のきっかけのセッションにも入れない（乗っ取った人が足した認証手段）。
	if status, res, _ := l.passkeyLogin(t, phone); status != 403 {
		t.Fatalf("login with a passkey added during the lock: %d %v", status, res)
	}
	l.advance(time.Second)
	if status, out := l.completeRelease(t, token); status != 200 || out["released"] != float64(1) {
		t.Fatalf("complete: %d %v", status, out)
	}
	if status, res, _ := l.passkeyLogin(t, old); status != 200 || res["next"] != nil {
		t.Fatalf("login after release: %d %v", status, res)
	}
}

// TestFlagSuspension は、印だけの停止（effect: flag。ADR 0130）がログインもセッションも止めず、一覧には残ることを確かめる。
func TestFlagSuspension(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "erin@example.com")
	erin := l.userID(t, "erin@example.com")
	path := "/v1/admin/users/" + erin + "/suspensions"

	for _, body := range []map[string]any{
		{"category": "tos_violation", "reason": "x", "effect": "flag", "self_release": []string{"request"}},
		{"category": "tos_violation", "reason": "x", "effect": "flag", "scope": map[string]any{"namespaces": []string{"payment"}}},
	} {
		if status, out := l.admin(t, path, owner, body); status != 400 || out["error"] != "invalid_effect" {
			t.Fatalf("invalid flag %v: %d %v", body, status, out)
		}
	}
	status, sp := l.admin(t, path, owner, map[string]any{"category": "tos_violation", "reason": "スパムの疑い 75", "effect": "flag"})
	if status != 201 || sp["effect"] != "flag" || sp["active"] != true {
		t.Fatalf("flag: %d %v", status, sp)
	}
	if status, _ := l.me(t, cookie); status != 200 {
		t.Fatalf("session after flag: %d", status)
	}
	if w := l.loginVerify(t, "erin@example.com"); w.Code != 200 {
		t.Fatalf("login after flag: %d %s", w.Code, w.Body)
	}
	var users struct {
		Users []struct {
			ID string `json:"id"`
		} `json:"users"`
	}
	if status := l.adminGet(t, "/v1/admin/users?status=suspended", owner, &users); status != 200 {
		t.Fatalf("search: %d", status)
	}
	for _, u := range users.Users {
		if u.ID == erin {
			t.Fatal("flagged user listed as suspended")
		}
	}
	if status := l.adminGet(t, "/v1/admin/users?status=active", owner, &users); status != 200 || !slices.ContainsFunc(users.Users, func(u struct {
		ID string `json:"id"`
	}) bool {
		return u.ID == erin
	}) {
		t.Fatalf("flagged user not listed as active: %d %+v", status, users)
	}
}

// TestPasswordChangeRelease は、復旧でパスワードを変えると解除のリンクが届き（ADR 0164）、同じパスワードの入れ直しと、
// パスワードだけのログインでの変更では届かないことを確かめる。
func TestPasswordChangeRelease(t *testing.T) {
	for name, generic := range map[string]bool{"password:set": false, "enroll": true} {
		t.Run(name, func(t *testing.T) { testPasswordChangeRelease(t, generic) })
	}
}

func testPasswordChangeRelease(t *testing.T, generic bool) {
	l := newPasswordEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "gina@example.com")
	gina := l.userID(t, "gina@example.com")
	const old, next = "a long and memorable passphrase", "another long passphrase"
	if status, out := l.mePost(t, cookie, "/v1/me/password:set", map[string]string{"password": old}); status != 204 {
		t.Fatalf("set: %d %v", status, out)
	}
	path := "/v1/admin/users/" + gina + "/suspensions"
	released := func() bool { return l.notes.last(t).Type == notify.TypeLockRelease }

	// 名前空間のロック：漏れたパスワードだけで入った人が変えても、解除のリンクは送らない。
	l.advance(time.Second)
	status, scoped := l.admin(t, path, owner, map[string]any{"category": "security_risk", "reason": "漏洩済みのパスワード",
		"scope": map[string]any{"namespaces": []string{"payment"}}, "self_release": []string{"password_changed"}})
	if status != 201 {
		t.Fatalf("scoped: %d %v", status, scoped)
	}
	_, _, stolen := l.passwordLogin(t, "gina@example.com", old)
	if status, out := l.mePost(t, stolen, "/v1/me/password:set", map[string]string{"password": next, "current_password": old}); status != 204 {
		t.Fatalf("change by password login: %d %v", status, out)
	}
	l.flushNotes(t)
	if released() {
		t.Fatal("link sent for a change in a password-only session")
	}
	if status, out := l.admin(t, "/v1/admin/suspensions/"+scoped["id"].(string)+":lift", owner, map[string]string{"reason": "次の確かめ"}); status != 200 {
		t.Fatalf("lift: %d %v", status, out)
	}

	// 全体のロック：復旧で変える。
	l.advance(time.Second)
	if status, sp := l.admin(t, path, owner, map[string]any{"category": "security_risk", "reason": "漏洩済みのパスワード",
		"self_release": []string{"password_changed"}}); status != 201 {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	status, _, rem := l.passwordLogin(t, "gina@example.com", next)
	if status != 200 {
		t.Fatalf("remediation login: %d", status)
	}
	if status, _ := l.mePost(t, rem, "/v1/me/password:set", map[string]string{"password": old, "current_password": next}); status != 401 {
		t.Fatalf("password change in remediation: %d", status)
	}
	l.advance(time.Second)
	_, st := l.mePost(t, "", "/v1/recovery/email:start", map[string]string{"email": "gina@example.com"})
	status, out, rec := l.post(t, "", "/v1/recovery/email:verify", map[string]string{"flow_id": st["flow_id"].(string), "code": l.claimLast(t)})
	if status != 200 {
		t.Fatalf("recovery: %d %v", status, out)
	}
	l.advance(time.Second)
	if status, out := l.mePost(t, rec, "/v1/me/password:set", map[string]string{"password": next}); status != 204 {
		t.Fatalf("same password: %d %v", status, out)
	}
	l.flushNotes(t)
	if released() {
		t.Fatal("link sent for the same password")
	}
	// 汎用の登録のパスでも、専用のパスと同じ。
	enroll := func(pw string) {
		t.Helper()
		status, ch := l.mePost(t, rec, "/v1/me/credentials/password:enroll-begin", map[string]any{"payload": map[string]string{"password": pw}})
		if status != 200 {
			t.Fatalf("enroll-begin: %d %v", status, ch)
		}
		if status, out := l.mePost(t, rec, "/v1/me/credentials/password:enroll-complete", map[string]any{"flow_id": ch["flow_id"]}); status != 200 {
			t.Fatalf("enroll-complete: %d %v", status, out)
		}
		l.flushNotes(t)
	}
	enroll(next)
	if released() {
		t.Fatal("link sent for the same password (generic path)")
	}
	viaSet := func(pw string) {
		t.Helper()
		if status, out := l.mePost(t, rec, "/v1/me/password:set", map[string]string{"password": pw}); status != 204 {
			t.Fatalf("reset: %d %v", status, out)
		}
		l.flushNotes(t)
	}
	if generic {
		enroll("a third long passphrase")
	} else {
		viaSet("a third long passphrase")
	}
	if !released() {
		t.Fatalf("no link: %+v", l.notes.last(t))
	}
	_, token := l.claimToken(t)
	if status, out := l.completeRelease(t, token); status != 200 || out["released"] != float64(1) {
		t.Fatalf("complete: %d %v", status, out)
	}
	if status, out, _ := l.passwordLogin(t, "gina@example.com", "a third long passphrase"); status != 200 || out["next"] != nil {
		t.Fatalf("login after release: %d %v", status, out)
	}
}

// TestSuspensionDuration は、長さで指定した停止（ADR 0164）が処理の時点から数えて終わることを確かめる。
func TestSuspensionDuration(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	l.login(t, "hal@example.com")
	path := "/v1/admin/users/" + l.userID(t, "hal@example.com") + "/suspensions"
	body := func(kv ...any) map[string]any {
		m := map[string]any{"category": "security_risk", "reason": "x"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	now := l.a.deps.Clock.Now()
	for _, b := range []map[string]any{body("duration_seconds", 0), body("duration_seconds", -1), body("duration_seconds", 315360001),
		body("duration_seconds", 1, "ends_at", now.Add(time.Hour)),
		body("duration_seconds", 1, "starts_at", "9999-12-31T23:59:59Z")} {
		if status, out := l.admin(t, path, owner, b); status != 400 {
			t.Fatalf("%v: %d %v", b, status, out)
		}
	}
	status, sp := l.admin(t, path, owner, body("duration_seconds", 1))
	if status != 201 {
		t.Fatalf("suspend: %d %v", status, sp)
	}
	start, err1 := time.Parse(time.RFC3339Nano, sp["starts_at"].(string))
	end, err2 := time.Parse(time.RFC3339Nano, sp["ends_at"].(string))
	if err1 != nil || err2 != nil || end.Sub(start) != time.Second {
		t.Fatalf("period: %v", sp)
	}
	if w := l.loginVerify(t, "hal@example.com"); w.Code != 403 {
		t.Fatalf("login while locked: %d", w.Code)
	}
	l.advance(time.Second)
	if w := l.loginVerify(t, "hal@example.com"); w.Code != 200 {
		t.Fatalf("login after 1s: %d %s", w.Code, w.Body)
	}
}
