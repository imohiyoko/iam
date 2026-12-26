package app

import (
	"context"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/takeover"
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

// intruder は、今の時刻に足した認証情報（乗っ取った人が足した passkey の代わり）でログインしたセッションを作り、トークンと
// 認証情報の ID を返す。
func (l *loginEnv) intruder(t *testing.T, userID string) (token, credID string) {
	t.Helper()
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		now := l.a.deps.Clock.Now()
		c := port.Credential{ID: id.New(id.Credential), PublicID: id.NewExternal(id.Credential), RealmID: l.a.realm.ID, UserID: userID,
			Method: "passkey", Data: []byte("{}"), DataVersion: 1, CreatedAt: now}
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
	// 入り直せば、新規登録のときに確かめたメール（同じ時刻）で、新規登録のログインを切れる。乗っ取った人の passkey は先に外す
	// （残っていればメールのログインに 2 要素目を求められる）。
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
