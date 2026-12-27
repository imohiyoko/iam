package app

import (
	"context"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// なりすましの依頼と許諾（ADR 0135）を HTTP で確かめる。

const myImpersonationRequests = "/v1/me/impersonation-requests"

// flushNote は通知を送り、最後の通知の種類を返す。
func (s supportEnv) flushNote(t *testing.T) string {
	t.Helper()
	if _, err := s.l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.l.notes.count() == 0 {
		return ""
	}
	return s.l.notes.last(t).Type
}

// myRequests は本人に見える依頼の ID を返す。
func (s supportEnv) myRequests(t *testing.T, cookie string) []map[string]any {
	t.Helper()
	code, out := s.l.meDo(t, "GET", cookie, myImpersonationRequests, nil)
	if code != 200 {
		t.Fatalf("my requests: %d %v", code, out)
	}
	var rs []map[string]any
	for _, r := range out["requests"].([]any) {
		rs = append(rs, r.(map[string]any))
	}
	return rs
}

// TestImpersonationRequestConsent は本人の承認の経路：依頼、本人の一覧、承認、拒否、取り消し、窓の終わり。
func TestImpersonationRequestConsent(t *testing.T) {
	s := newSupportEnv(t, func(c *config.Config) { c.OIDC.Impersonation.MinFactors = 0 })
	l := s.l
	_, aliceCookie := l.login(t, "alice@example.com")
	alice := l.userID(t, "alice@example.com")
	opID, opAdmin := l.operator(t, "ops@example.com", role.RealmOwner)
	opToken, _ := s.operatorToken(t, "ops@example.com")

	// 入力の誤り。
	for name, body := range map[string]map[string]any{
		"no reason":       {"reason": ""},
		"unknown client":  {"client_id": "cli_00000000000000000000000000"},
		"long window":     {"window_seconds": 3 * 3600},
		"short window":    {"window_seconds": 10},
		"bad approval":    {"approval": "nobody"},
		"unconsented off": {"approval": "operators"},
		"hold for user":   {"notify_hold_until": time.Now().Add(time.Hour).Format(time.RFC3339)},
	} {
		if code, out := s.request(t, opAdmin, alice, body); code != 400 {
			t.Fatalf("%s: %d %v", name, code, out)
		}
	}
	if code, out := s.request(t, opAdmin, "usr_00000000000000000000000000", nil); code != 404 {
		t.Fatalf("unknown user: %d %v", code, out)
	}

	// 依頼すると本人に知らせ、本人の一覧に出る（依頼した運営者は見せない）。同じ組の依頼は重ねられない。
	code, out := s.request(t, opAdmin, alice, map[string]any{"reference": "INC-1", "window_seconds": 600})
	if code != 201 || out["status"] != "pending" || out["requester_id"] != opID || out["user_id"] != alice || out["window_seconds"] != float64(600) {
		t.Fatalf("request: %d %v", code, out)
	}
	rid := out["id"].(string)
	if typ := s.flushNote(t); typ != "impersonation_requested" {
		t.Fatalf("notification: %s", typ)
	}
	if code, out := s.request(t, opAdmin, alice, nil); code != 409 || out["error"] != "request_exists" {
		t.Fatalf("duplicate: %d %v", code, out)
	}
	mine := s.myRequests(t, aliceCookie)
	if len(mine) != 1 || mine[0]["id"] != rid || mine[0]["reference"] != "INC-1" || mine[0]["client_id"] != s.support.clientID ||
		mine[0]["requester_id"] != nil || mine[0]["status"] != "pending" {
		t.Fatalf("my requests: %v", mine)
	}
	// 他人の依頼は見えない。
	_, bobCookie := l.login(t, "bob@example.com")
	if code, _ := l.meDo(t, "POST", bobCookie, myImpersonationRequests+"/"+rid+":approve", map[string]any{}); code != 404 {
		t.Fatalf("someone else's request: %d", code)
	}
	if len(s.myRequests(t, bobCookie)) != 0 {
		t.Fatal("bob sees alice's request")
	}
	// 承認待ちのうちはなりすませない。
	if status, _ := s.impersonate(t, opToken, alice, rid); status != 400 {
		t.Fatalf("pending: %d", status)
	}
	// 本人は依頼より長い窓にはできない。短くはできる。
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+":approve", map[string]any{"window_seconds": 1200}); code != 400 ||
		out["error"] != "invalid_window" {
		t.Fatalf("longer window: %d %v", code, out)
	}
	code, out = l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+":approve", map[string]any{"window_seconds": 300})
	if code != 200 || out["status"] != "approved" || out["window_seconds"] != float64(300) || out["ends_at"] == nil {
		t.Fatalf("approve: %d %v", code, out)
	}
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+":deny", nil); code != 409 || out["error"] != "request_not_pending" {
		t.Fatalf("deny approved: %d %v", code, out)
	}

	// なりすましのトークンは窓を超えず、イントロスペクションは依頼と本人の承認を返す。
	status, res := s.impersonate(t, opToken, alice, rid)
	if status != 200 || res["expires_in"].(float64) > 300 {
		t.Fatalf("impersonate: %d %v", status, res)
	}
	imp := res["access_token"].(string)
	if in := s.down.introspect(t, imp); in["active"] != true || in["impersonation_request"] != rid || in["impersonation_consented"] != true ||
		in["impersonation_ends_at"] == nil {
		t.Fatalf("introspect: %v", in)
	}
	// 本人の取り消しは、発行済みのトークンにもすぐに効く。取り消しは繰り返せる。
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+":revoke", nil); code != 200 || out["status"] != "revoked" {
		t.Fatalf("revoke: %d %v", code, out)
	}
	if in := s.down.introspect(t, imp); in["active"] != false {
		t.Fatalf("after revoke: %v", in)
	}
	if code, _ := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+":revoke", nil); code != 200 {
		t.Fatalf("revoke again: %d", code)
	}
	if status, _ := s.impersonate(t, opToken, alice, rid); status != 400 {
		t.Fatalf("revoked request: %d", status)
	}

	// 拒否。拒否した依頼は取り消せない。
	code, out = s.request(t, opAdmin, alice, nil)
	if code != 201 {
		t.Fatalf("second request: %d %v", code, out)
	}
	rid2 := out["id"].(string)
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid2+":deny", nil); code != 200 || out["status"] != "denied" {
		t.Fatalf("deny: %d %v", code, out)
	}
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid2+":revoke", nil); code != 409 || out["error"] != "request_not_active" {
		t.Fatalf("revoke denied: %d %v", code, out)
	}

	// 窓の終わり：既定の窓（30 分）を過ぎると、トークンは使えず、依頼は ended。
	rid3 := s.approved(t, opAdmin, alice, aliceCookie)
	_, res = s.impersonate(t, opToken, alice, rid3)
	imp3 := res["access_token"].(string)
	l.advance(31 * time.Minute)
	if in := s.down.introspect(t, imp3); in["active"] != false {
		t.Fatalf("after window: %v", in)
	}
	// 管理 API の運営者のセッションには直近の認証が要るので、時刻を進めた後は新しい運営者で確かめる。
	_, ops2Admin := l.operator(t, "ops2@example.com", role.RealmOwner)
	if code, out := l.adminDo(t, "GET", ops2Admin, "/v1/admin/impersonation-requests/"+rid3, nil); code != 200 || out["status"] != "ended" {
		t.Fatalf("ended: %d %v", code, out)
	}
	// 承認待ちの期限（既定 24 時間）を過ぎた依頼は expired。期限切れの依頼は承認できない。
	_, out = s.request(t, ops2Admin, alice, nil)
	rid4 := out["id"].(string)
	l.advance(25 * time.Hour)
	_, aliceCookie = l.login(t, "alice@example.com")
	_, admin := l.operator(t, "auditor@example.com", role.RealmOwner)
	if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid4+":approve", map[string]any{}); code != 409 || out["error"] != "request_not_pending" {
		t.Fatalf("approve expired: %d %v", code, out)
	}

	// 管理 API の一覧：本人か依頼者のどちらか 1 つで絞る。
	if code, out := l.adminDo(t, "GET", admin, "/v1/admin/impersonation-requests", nil); code != 400 {
		t.Fatalf("list without filter: %d %v", code, out)
	}
	code, out = l.adminDo(t, "GET", admin, "/v1/admin/impersonation-requests?user_id="+alice, nil)
	if rs, _ := out["requests"].([]any); code != 200 || len(rs) != 4 || rs[0].(map[string]any)["id"] != rid4 || rs[0].(map[string]any)["status"] != "expired" {
		t.Fatalf("list by user: %d %v", code, out)
	}
	code, out = l.adminDo(t, "GET", admin, "/v1/admin/impersonation-requests?requester_id="+opID, nil)
	if rs, _ := out["requests"].([]any); code != 200 || len(rs) != 3 {
		t.Fatalf("list by requester: %d %v", code, out)
	}

	types := map[string]int{}
	for _, e := range l.auditTypes(t) {
		types[e.Type]++
	}
	if types["impersonation.requested"] != 4 || types["impersonation.consented"] != 2 || types["impersonation.denied"] != 1 || types["impersonation.revoked"] != 1 {
		t.Fatalf("audit: %v", types)
	}
}

// TestImpersonationRequestUnconsented は本人の許諾なしの経路：運営者の承認、自分の依頼の承認の禁止、本人には見るだけ、通知の保留。
func TestImpersonationRequestUnconsented(t *testing.T) {
	s := newSupportEnv(t, func(c *config.Config) {
		c.OIDC.Impersonation.MinFactors = 0
		c.OIDC.Impersonation.Unconsented.Enabled = true
	})
	l := s.l
	_, aliceCookie := l.login(t, "alice@example.com")
	alice := l.userID(t, "alice@example.com")
	_, opAdmin := l.operator(t, "ops@example.com", role.RealmOwner)
	opToken, _ := s.operatorToken(t, "ops@example.com")
	_, approverAdmin := l.operator(t, "lead@example.com", role.RealmOwner)
	_, helpAdmin := l.operator(t, "help@example.com", role.RealmSupport)

	code, out := s.request(t, opAdmin, alice, map[string]any{"approval": "operators", "reference": "warrant-7"})
	if code != 201 || out["status"] != "pending" || out["approvals_required"] != float64(1) {
		t.Fatalf("request: %d %v", code, out)
	}
	rid := out["id"].(string)
	// 依頼者は自分の依頼を承認できない。承認の権限の無い運営者も承認できない。
	if code, out := l.adminDo(t, "POST", opAdmin, "/v1/admin/impersonation-requests/"+rid+":approve", nil); code != 403 || out["error"] != "self_approval" {
		t.Fatalf("self approval: %d %v", code, out)
	}
	if code, _ := l.adminDo(t, "POST", helpAdmin, "/v1/admin/impersonation-requests/"+rid+":approve", nil); code != 403 {
		t.Fatalf("support approves: %d", code)
	}
	// 本人には見えるが、承認も取り消しもできない。
	mine := s.myRequests(t, aliceCookie)
	if len(mine) != 1 || mine[0]["approval"] != "operators" {
		t.Fatalf("my requests: %v", mine)
	}
	for _, verb := range []string{":approve", ":deny", ":revoke"} {
		if code, out := l.meDo(t, "POST", aliceCookie, myImpersonationRequests+"/"+rid+verb, map[string]any{}); code != 409 || out["error"] != "wrong_approval_path" {
			t.Fatalf("user %s: %d %v", verb, code, out)
		}
	}
	code, out = l.adminDo(t, "POST", approverAdmin, "/v1/admin/impersonation-requests/"+rid+":approve", nil)
	if code != 200 || out["status"] != "approved" || len(out["approvals"].([]any)) != 1 {
		t.Fatalf("approve: %d %v", code, out)
	}
	status, res := s.impersonate(t, opToken, alice, rid)
	if status != 200 {
		t.Fatalf("impersonate: %d %v", status, res)
	}
	if in := s.down.introspect(t, res["access_token"].(string)); in["impersonation_consented"] != false {
		t.Fatalf("introspect: %v", in)
	}
	// 運営者の取り消し。
	if code, out := l.adminDo(t, "POST", s.owner, "/v1/admin/impersonation-requests/"+rid+":revoke", nil); code != 200 || out["status"] != "revoked" ||
		out["revoked_by"] == nil {
		t.Fatalf("revoke: %d %v", code, out)
	}

	// 通知の保留：保留の間は本人に知らせず、一覧にも出さない。期限に知らせる。
	_ = s.flushNote(t)
	before := l.notes.count()
	hold := l.a.deps.Clock.Now().Add(48 * time.Hour)
	if code, out := s.request(t, opAdmin, alice, map[string]any{"approval": "operators", "notify_hold_until": hold.Add(100 * 24 * time.Hour)}); code != 400 ||
		out["error"] != "invalid_notify_hold" {
		t.Fatalf("hold too long: %d %v", code, out)
	}
	code, out = s.request(t, opAdmin, alice, map[string]any{"approval": "operators", "notify_hold_until": hold})
	if code != 201 {
		t.Fatalf("held request: %d %v", code, out)
	}
	held := out["id"].(string)
	if _, err := l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if l.notes.count() != before {
		t.Fatalf("notified while held: %+v", l.notes.last(t))
	}
	for _, r := range s.myRequests(t, aliceCookie) {
		if r["id"] == held {
			t.Fatal("held request is visible")
		}
	}
	l.advance(49 * time.Hour)
	if _, err := l.a.scheduler.Fire(t.Context()); err != nil {
		t.Fatal(err)
	}
	if typ := s.flushNote(t); typ != "impersonation_disclosed" || l.notes.last(t).UserID != alice {
		t.Fatalf("disclosed: %s", typ)
	}
	_, aliceCookie = l.login(t, "alice@example.com")
	found := false
	for _, r := range s.myRequests(t, aliceCookie) {
		found = found || r["id"] == held
	}
	if !found {
		t.Fatal("disclosed request is not visible")
	}
}

// TestImpersonationRequestNoApprovers は、承認の必須数が 0 なら依頼を作った時点で承認済みになることを確かめる（特別扱いではなく、
// 承認の数が必須数に足りているだけ）。
func TestImpersonationRequestNoApprovers(t *testing.T) {
	s := newSupportEnv(t, func(c *config.Config) {
		c.OIDC.Impersonation.MinFactors = 0
		c.OIDC.Impersonation.Unconsented.Enabled = true
		c.OIDC.Impersonation.Unconsented.Approvers = 0
	})
	l := s.l
	_, _ = l.login(t, "alice@example.com")
	alice := l.userID(t, "alice@example.com")
	_, opAdmin := l.operator(t, "ops@example.com", role.RealmOwner)
	opToken, _ := s.operatorToken(t, "ops@example.com")
	code, out := s.request(t, opAdmin, alice, map[string]any{"approval": "operators"})
	if code != 201 || out["status"] != "approved" || out["approvals_required"] != float64(0) {
		t.Fatalf("request: %d %v", code, out)
	}
	if status, res := s.impersonate(t, opToken, alice, out["id"].(string)); status != 200 {
		t.Fatalf("impersonate: %d %v", status, res)
	}

	// 代理できる時間は連携先ごとに変えられる（設定の上限は超えない）。
	if code, out := l.setExchange(t, s.owner, s.support.clientID, map[string]any{"audiences": []string{s.down.clientID}, "impersonation": true,
		"impersonation_window_default": 120, "impersonation_window_max": 300}); code != 200 || out["impersonation_window_max"] != float64(300) {
		t.Fatalf("client windows: %d %v", code, out)
	}
	if code, out := l.setExchange(t, s.owner, s.support.clientID, map[string]any{"audiences": []string{s.down.clientID}, "impersonation": true,
		"impersonation_window_default": 600, "impersonation_window_max": 300}); code != 400 {
		t.Fatalf("default over max: %d %v", code, out)
	}
	if code, out := l.setExchange(t, s.owner, s.down.clientID, map[string]any{"audiences": []string{s.down.clientID},
		"impersonation_window_max": 300}); code != 400 {
		t.Fatalf("window without impersonation: %d %v", code, out)
	}
	_, _ = l.login(t, "bob@example.com")
	bob := l.userID(t, "bob@example.com")
	if code, out := s.request(t, opAdmin, bob, map[string]any{"approval": "operators", "window_seconds": 600}); code != 400 || out["error"] != "invalid_window" {
		t.Fatalf("over client max: %d %v", code, out)
	}
	if code, out := s.request(t, opAdmin, bob, map[string]any{"approval": "operators"}); code != 201 || out["window_seconds"] != float64(120) {
		t.Fatalf("client default: %d %v", code, out)
	}
}

// TestImpersonationRequestsOff は、フィーチャー impersonation が動いていなければ依頼の API が 404 であることを確かめる。
func TestImpersonationRequestsOff(t *testing.T) {
	l := exchangeEnv(t, nil, feature.TokenExchange)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "alice@example.com")
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/impersonation-requests?user_id="+l.userID(t, "alice@example.com"), nil); code != 404 ||
		out["error"] != "impersonation_disabled" {
		t.Fatalf("admin: %d %v", code, out)
	}
	if code, _ := l.meDo(t, "GET", cookie, myImpersonationRequests, nil); code != 404 {
		t.Fatalf("me: %d", code)
	}
}
