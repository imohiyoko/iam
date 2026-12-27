package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 本人が乗っ取りに気づいて止める（ADR 0133）を HTTP で確かめる。

func newTakeoverEnv(t *testing.T) *loginEnv {
	t.Helper()
	return newProtectEnv(t, []string{feature.DeviceRecognition, feature.TakeoverResponse}, nil, nil)
}

func (l *loginEnv) fake() *clock.Fake { return l.a.deps.Clock.(*clock.Fake) }

// internalID はメールアドレスのユーザーの内部 ID。
func (l *loginEnv) internalID(t *testing.T, email string) string {
	t.Helper()
	var out string
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		e, err := l.a.accounts.FindByEmail(ctx, tx, l.a.realm.ID, email)
		out = e.UserID
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// intruder は、今の時刻に足した認証情報（乗っ取った人が足した認証手段の代わり。方式は登録していない名前）でログインしたセッションを作り、トークンと
// 認証情報の ID を返す。
func (l *loginEnv) intruder(t *testing.T, userID string) (token, credID string) {
	t.Helper()
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		now := l.a.deps.Clock.Now()
		c := port.Credential{ID: id.New(id.Credential), PublicID: id.NewExternal(id.Credential), RealmID: l.a.realm.ID, UserID: userID,
			Method: "intruder_key", Data: []byte("{}"), DataVersion: 1, CreatedAt: now}
		if err := tx.Credentials().Create(ctx, c); err != nil {
			return err
		}
		credID = c.ID
		is, err := l.a.sessions.Issue(ctx, tx, session.Issue{RealmID: l.a.realm.ID, UserID: userID, AuthMethods: []string{"hwk", "user"},
			Credentials: []string{c.ID}})
		token = is.Token
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, credID
}

func sessionID(t *testing.T, token string) string {
	t.Helper()
	sid, _, ok := session.SplitToken(token)
	if !ok {
		t.Fatalf("bad token %q", token)
	}
	return sid
}

// 先にいた方を守る：乗っ取った人は、後から足した認証手段では本人の（先に始まった）セッションを切れない。
// 本人は、後から来たセッションを再認証なしで切れる。
func TestTakeoverRevokeSeniority(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, first := l.login(t, email) // 新規登録のログイン
	l.fake().Advance(time.Hour)
	_, mine := l.login(t, email)
	uid := l.internalID(t, email)
	l.fake().Advance(time.Hour)
	theirs, cred := l.intruder(t, uid)

	// 乗っ取った人は、直近の認証があっても本人のセッションを切れない。
	if code, out := l.bearerDo(t, "POST", theirs, "/v1/me/sessions/"+sessionID(t, mine)+":revoke", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("intruder revoke: %d %v", code, out)
	}
	if code, _ := l.bearerDo(t, "GET", mine, "/v1/me", nil); code != 200 {
		t.Fatalf("my session was revoked: %d", code)
	}

	// 一覧には系列・始まりの時刻・User-Agent が出る。
	code, out := l.bearerDo(t, "GET", mine, "/v1/me/sessions", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	for _, x := range out["sessions"].([]any) {
		s := x.(map[string]any)
		if s["sid"] == nil || s["lineage_started_at"] == nil {
			t.Fatalf("lineage missing: %v", s)
		}
		if s["id"] == sessionID(t, mine) && s["device_id"] == nil {
			t.Fatalf("device missing on a browser login: %v", s)
		}
	}

	// 本人は、自分より後に始まった系列を、直近の認証が無くても切れる。
	l.fake().Advance(30 * time.Minute)
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":revoke", nil); code != 204 {
		t.Fatalf("revoke newer: %d %v", code, out)
	}
	if code, _ := l.bearerDo(t, "GET", theirs, "/v1/me", nil); code != 401 {
		t.Fatalf("intruder session still works: %d", code)
	}

	// 自分より先に始まった系列は、直近の認証が要る。
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, first)+":revoke", nil); code != 401 || out["error"] != codeReauthRequired {
		t.Fatalf("stale revoke older: %d %v", code, out)
	}
	// 入り直せば、新規登録のときに確かめたメール（同じ時刻）で、新規登録のログインを切れる（乗っ取った人の認証情報は外しておく）。
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		return tx.Credentials().Revoke(ctx, l.a.realm.ID, cred, l.a.deps.Clock.Now(), "test")
	})
	if err != nil {
		t.Fatal(err)
	}
	_, again := l.login(t, email)
	if code, out := l.bearerDo(t, "POST", again, "/v1/me/sessions/"+sessionID(t, first)+":revoke", nil); code != 204 {
		t.Fatalf("revoke older after reauth: %d %v", code, out)
	}
}

// フィーチャーが無ければ今までどおり、どのセッションも切れる。
func TestTakeoverRevokeWithoutFeature(t *testing.T) {
	l := newProtectEnv(t, []string{feature.DeviceRecognition}, nil, nil)
	const email = "pat@example.com"
	_, mine := l.login(t, email)
	l.fake().Advance(time.Hour)
	theirs, _ := l.intruder(t, l.internalID(t, email))
	if code, out := l.bearerDo(t, "POST", theirs, "/v1/me/sessions/"+sessionID(t, mine)+":revoke", nil); code != 204 {
		t.Fatalf("revoke: %d %v", code, out)
	}
}

// 系列を引き継ぐ（ID の入れ替え）と、始まりの時刻と端末も引き継ぐ。
func TestTakeoverLineageCarried(t *testing.T) {
	l := newTakeoverEnv(t)
	_, tok := l.login(t, "pat@example.com")
	ctx := context.Background()
	old, err := l.a.sessions.List(ctx, l.a.realm.ID, l.internalID(t, "pat@example.com"))
	if err != nil || len(old) != 1 {
		t.Fatalf("list: %v %v", old, err)
	}
	l.fake().Advance(time.Minute)
	is, err := l.a.sessions.Rotate(ctx, l.a.realm.ID, sessionID(t, tok), "req")
	if err != nil {
		t.Fatal(err)
	}
	if !is.Session.LineageStartedAt.Equal(old[0].LineageStartedAt) || is.Session.DeviceID != old[0].DeviceID || is.Session.DeviceID == "" {
		t.Fatalf("not carried: %+v vs %+v", is.Session, old[0])
	}
	var got port.Session
	err = l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		got, err = tx.Sessions().Get(ctx, l.a.realm.ID, is.Session.ID)
		return err
	})
	if err != nil || !got.LineageStartedAt.Equal(old[0].LineageStartedAt) || got.DeviceID != old[0].DeviceID {
		t.Fatalf("stored: %+v %v", got, err)
	}
}

// パスワードで入ったセッションは、今のパスワードも対象の系列が始まった時点で設定済みでなければ、前からの認証手段に数えない
// （乗っ取った人が設定し直したパスワードで、本人のセッションを切らせない）。
func TestTakeoverPasswordSetAfterTarget(t *testing.T) {
	l := newTakeoverEnv(t)
	const email, pw = "pat@example.com", "a long and memorable passphrase"
	l.login(t, email)
	l.fake().Advance(time.Hour)
	_, mine := l.login(t, email)
	l.fake().Advance(time.Minute)
	if status, res := l.mePost(t, mine, "/v1/me/password:set", map[string]string{"password": pw}); status != 204 {
		t.Fatalf("set password: %d %v", status, res)
	}
	l.fake().Advance(time.Minute)
	code, out, pwSession := l.pwFrom(t, "198.51.100.10", email, pw)
	if code != 200 || pwSession == "" {
		t.Fatalf("password login: %d %v", code, out)
	}
	if code, out := l.bearerDo(t, "POST", pwSession, "/v1/me/sessions/"+sessionID(t, mine)+":revoke", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("revoke with newer password: %d %v", code, out)
	}
}

// reportFlow は端末 A で本人が入り、後から端末 B で乗っ取った人が（メールのコードで）入った状態を作る。
func (l *loginEnv) reportFlow(t *testing.T, email string) (devA, devB *string, mine, theirs string) {
	t.Helper()
	a, b := "", ""
	devA, devB = &a, &b
	l.device = devA
	l.login(t, email) // 新規登録
	l.fake().Advance(time.Hour)
	_, mine = l.login(t, email)
	l.fake().Advance(time.Hour)
	l.device = devB
	_, theirs = l.login(t, email)
	l.device = devA
	return devA, devB, mine, theirs
}

// 「自分ではない」の報告：その系列を切り、その端末からこのアカウントへのログインを締め出す。本人は一覧から外せる。
func TestTakeoverReportBlocksDevice(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, devB, mine, theirs := l.reportFlow(t, email)

	// 自分のセッションは報告できない。
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, mine)+":report", nil); code != 400 || out["error"] != "own_session" {
		t.Fatalf("report own: %d %v", code, out)
	}
	// 後から足した認証手段で入った人は本人を報告できない（先にいた方を守る）。メールのコードで入った人は本人と見分けられない
	// （限界。締め出されても本人は前からのメールで解ける。ADR 0133）。
	added, cred := l.intruder(t, l.internalID(t, email))
	if code, out := l.bearerDo(t, "POST", added, "/v1/me/sessions/"+sessionID(t, mine)+":report", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("intruder report: %d %v", code, out)
	}
	// 足された認証情報は外しておく（締め出しの確かめにかかわらない）。
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		return tx.Credentials().Revoke(ctx, l.a.realm.ID, cred, l.a.deps.Clock.Now(), "test")
	})
	if err != nil {
		t.Fatal(err)
	}
	notes := l.flushNotes(t)
	code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":report", nil)
	if code != 200 || out["revoked"] != float64(1) || out["block"] == nil {
		t.Fatalf("report: %d %v", code, out)
	}
	if code, _ := l.bearerDo(t, "GET", theirs, "/v1/me", nil); code != 401 {
		t.Fatalf("reported session still works: %d", code)
	}
	if l.flushNotes(t) == notes || l.notes.last(t).Type != takeover.TypeTakeoverReported {
		t.Fatalf("no notice: %+v", l.notes.last(t))
	}
	if e := l.lastAudit(t, takeover.EventDeviceBlock); e.Type == "" {
		t.Fatal("no audit event")
	}

	// 締め出した端末からは、メールのコードが通っても入れない。
	l.device = devB
	w := l.loginVerify(t, email)
	if w.Code != 403 || !strings.Contains(w.Body.String(), takeover.CodeDeviceBlocked) {
		t.Fatalf("blocked device login: %d %s", w.Code, w.Body)
	}
	// 端末の Cookie を捨てれば新しい端末として入れる（限界。ADR 0133）。
	fresh := ""
	l.device = &fresh
	if w := l.loginVerify(t, email); w.Code != 200 {
		t.Fatalf("fresh device: %d %s", w.Code, w.Body)
	}

	// 一覧と外す。外すには直近の認証が要る。
	l.device = nil
	code, out = l.bearerDo(t, "GET", mine, "/v1/me/device-blocks", nil)
	bs, _ := out["blocks"].([]any)
	if code != 200 || len(bs) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	bid := bs[0].(map[string]any)["id"].(string)
	l.fake().Advance(30 * time.Minute)
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/device-blocks/"+bid+":remove", nil); code != 401 || out["error"] != codeReauthRequired {
		t.Fatalf("stale remove: %d %v", code, out)
	}
	a := ""
	l.device = &a
	_, again := l.login(t, email)
	if code, out := l.bearerDo(t, "POST", again, "/v1/me/device-blocks/"+bid+":remove", nil); code != 204 {
		t.Fatalf("remove: %d %v", code, out)
	}
	l.device = devB
	if w := l.loginVerify(t, email); w.Code != 200 {
		t.Fatalf("after remove: %d %s", w.Code, w.Body)
	}
}

// 間違えて締め出した端末からは、前からのメールに届くリンクで解ける。
func TestTakeoverReleaseByEmail(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, devB, mine, theirs := l.reportFlow(t, email)
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":report", nil); code != 200 {
		t.Fatalf("report: %d %v", code, out)
	}
	before := l.flushNotes(t)
	// 締め出されていない端末や知らないアドレスでは何も送らない（応答は同じ）。
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/device-blocks:request-release", map[string]string{"email": email}); w.Code != 202 {
		t.Fatalf("request from unblocked: %d %s", w.Code, w.Body)
	}
	l.device = devB
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/device-blocks:request-release", map[string]string{"email": "nobody@example.com"}); w.Code != 202 {
		t.Fatalf("request unknown: %d %s", w.Code, w.Body)
	}
	if l.flushNotes(t) != before {
		t.Fatal("link sent without a block")
	}
	if w := l.do(t, l.a.PublicHandler(), "POST", "/v1/device-blocks:request-release", map[string]string{"email": email}); w.Code != 202 {
		t.Fatalf("request: %d %s", w.Code, w.Body)
	}
	l.flushNotes(t)
	if n := l.notes.last(t); n.Type != takeover.TypeDeviceBlockRelease {
		t.Fatalf("notification: %+v", n)
	}
	to, token := l.claimToken(t)
	if to != email {
		t.Fatalf("sent to %q", to)
	}
	release := func(tok string) int {
		return l.do(t, l.a.PublicHandler(), "POST", "/v1/device-blocks:release", map[string]string{"token": tok}).Code
	}
	if c := release("nope"); c != 400 {
		t.Fatalf("bad token: %d", c)
	}
	if c := release(token); c != 204 {
		t.Fatalf("release: %d", c)
	}
	if c := release(token); c != 400 {
		t.Fatalf("token reused: %d", c)
	}
	if w := l.loginVerify(t, email); w.Code != 200 {
		t.Fatalf("after release: %d %s", w.Code, w.Body)
	}
}

// 運営者は締め出しを見て外せる。
func TestTakeoverAdminDeviceBlocks(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, devB, mine, theirs := l.reportFlow(t, email)
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":report", nil); code != 200 {
		t.Fatalf("report: %d %v", code, out)
	}
	uid := l.userID(t, email)
	l.device = nil
	_, op := l.operator(t, "sec@example.com", role.RealmSecurity)
	code, out := l.adminDo(t, "GET", op, "/v1/admin/users/"+uid+"/device-blocks", nil)
	bs, _ := out["blocks"].([]any)
	if code != 200 || len(bs) != 1 {
		t.Fatalf("admin list: %d %v", code, out)
	}
	bid := bs[0].(map[string]any)["id"].(string)
	if code, out := l.adminDo(t, "POST", op, "/v1/admin/users/"+uid+"/device-blocks/nope:remove", nil); code != 404 {
		t.Fatalf("remove unknown: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", op, "/v1/admin/users/"+uid+"/device-blocks/"+bid+":remove", nil); code != 204 {
		t.Fatalf("admin remove: %d %v", code, out)
	}
	l.device = devB
	if w := l.loginVerify(t, email); w.Code != 200 {
		t.Fatalf("after admin remove: %d %s", w.Code, w.Body)
	}
}

// 報告で端末を締め出さないこともできる。
func TestTakeoverReportWithoutBlock(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, devB, mine, theirs := l.reportFlow(t, email)
	code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":report", map[string]any{"block_device": false})
	if code != 200 || out["block"] != nil {
		t.Fatalf("report: %d %v", code, out)
	}
	l.device = devB
	if w := l.loginVerify(t, email); w.Code != 200 {
		t.Fatalf("not blocked: %d %s", w.Code, w.Body)
	}
}

// 見直し：報告した系列が始まってから足されたものを並べ、選んだものを取り消す。乗っ取った人は本人の足したものを取り消せない。
func TestTakeoverSecurityReview(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, _, mine, theirs := l.reportFlow(t, email)
	uid := l.internalID(t, email)
	// 乗っ取った人が、報告する系列より後に認証情報を足した。
	l.fake().Advance(time.Minute)
	added, cred := l.intruder(t, uid)
	var credPublic string
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		c, err := tx.Credentials().Get(ctx, l.a.realm.ID, cred)
		credPublic = c.PublicID
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	code, out := l.bearerDo(t, "POST", mine, "/v1/me/sessions/"+sessionID(t, theirs)+":report", map[string]any{"block_device": false})
	if code != 200 || out["since"] == nil {
		t.Fatalf("report: %d %v", code, out)
	}
	since := out["since"].(string)

	code, out = l.bearerDo(t, "GET", mine, "/v1/me/security-review?since="+since, nil)
	items, _ := out["items"].([]any)
	if code != 200 || len(items) != 1 {
		t.Fatalf("review: %d %v", code, out)
	}
	it := items[0].(map[string]any)
	if it["kind"] != "credential" || it["id"] != credPublic || it["label"] != "intruder_key" {
		t.Fatalf("item: %v", it)
	}
	body := map[string]any{"since": since, "items": []map[string]string{{"kind": "credential", "id": credPublic}, {"kind": "email", "id": "eml_nope"}}}

	// 後から足した認証手段で入った人は取り消せない。
	if code, out := l.bearerDo(t, "POST", added, "/v1/me/security-review:revert", body); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("intruder revert: %d %v", code, out)
	}
	// 本人は直近の認証が要る。
	l.fake().Advance(30 * time.Minute)
	if code, out := l.bearerDo(t, "POST", mine, "/v1/me/security-review:revert", body); code != 401 || out["error"] != codeReauthRequired {
		t.Fatalf("stale revert: %d %v", code, out)
	}
	// 前からのメールで入り直した本人は取り消せる。
	_, fresh := l.login(t, email)
	code, out = l.bearerDo(t, "POST", fresh, "/v1/me/security-review:revert", body)
	rs, _ := out["results"].([]any)
	if code != 200 || len(rs) != 2 || rs[0].(map[string]any)["result"] != "reverted" || rs[1].(map[string]any)["result"] != "not_found" {
		t.Fatalf("revert: %d %v", code, out)
	}
	if code, _ := l.bearerDo(t, "GET", added, "/v1/me", nil); code == 200 {
		t.Fatal("session from the reverted credential still works")
	}
	code, out = l.bearerDo(t, "GET", fresh, "/v1/me/security-review?since="+since, nil)
	if items, _ := out["items"].([]any); code != 200 || len(items) != 0 {
		t.Fatalf("review after revert: %d %v", code, out)
	}
}

// 長く使われていない先の系列（security.takeover.stale_after。既定 3 日）は、前からの認証手段が無くても、直近の認証だけで切れる
// （passkey を入れ替えて古いものを消した本人が、古い端末のセッションを片付けられるように）。報告（端末の締め出し）には効かない。
func TestTakeoverRevokeStaleLineage(t *testing.T) {
	l := newTakeoverEnv(t)
	const email = "pat@example.com"
	_, old := l.login(t, email)
	uid := l.internalID(t, email)
	l.fake().Advance(time.Hour)
	fresh, _ := l.intruder(t, uid) // 入れ替えた後の認証手段（古い系列より新しい）
	if code, out := l.bearerDo(t, "POST", fresh, "/v1/me/sessions/"+sessionID(t, old)+":revoke", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("revoke a recently used older lineage: %d %v", code, out)
	}

	// 古い系列が 3 日使われなければ切れる（無操作の期限 7 日の内）。
	l.fake().Advance(3*24*time.Hour - time.Hour)
	fresh, _ = l.intruder(t, uid)
	if code, out := l.bearerDo(t, "POST", fresh, "/v1/me/sessions/"+sessionID(t, old)+":report", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("report a stale older lineage: %d %v", code, out)
	}
	if code, out := l.bearerDo(t, "POST", fresh, "/v1/me/sessions/"+sessionID(t, old)+":revoke", nil); code != 204 {
		t.Fatalf("revoke a stale older lineage: %d %v", code, out)
	}
	if code, _ := l.bearerDo(t, "GET", old, "/v1/me", nil); code != 401 {
		t.Fatalf("stale lineage still works: %d", code)
	}
}

// stale_after: 0 なら、使われていない系列でも前からの認証手段が要る。
func TestTakeoverRevokeStaleLineageOff(t *testing.T) {
	l := newProtectEnv(t, []string{feature.DeviceRecognition, feature.TakeoverResponse}, func(c *config.Config) {
		c.Security.Takeover.StaleAfter = 0
	}, nil)
	const email = "pat@example.com"
	_, old := l.login(t, email)
	uid := l.internalID(t, email)
	l.fake().Advance(4 * 24 * time.Hour)
	fresh, _ := l.intruder(t, uid)
	if code, out := l.bearerDo(t, "POST", fresh, "/v1/me/sessions/"+sessionID(t, old)+":revoke", nil); code != 403 || out["error"] != takeover.CodeOlderCredentialRequired {
		t.Fatalf("revoke with stale_after off: %d %v", code, out)
	}
}
