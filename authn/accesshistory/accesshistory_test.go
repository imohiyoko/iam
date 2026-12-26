package accesshistory_test

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/accesshistory"
	"github.com/imohiyoko/iam/internal/testkit"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

const (
	chromeWindows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	safariMac     = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17.5 Safari/605.1.15"
)

// geo は試験用の GeoIP（/24 の先頭のアドレスで引く）。
type geo map[string]port.GeoLocation

func (g geo) Lookup(_ context.Context, ip string) (port.GeoLocation, bool, error) {
	if ip == "192.0.2.0" {
		return port.GeoLocation{}, false, errors.New("geoip down")
	}
	l, ok := g[ip]
	return l, ok, nil
}

var testGeo = geo{
	"198.51.100.0": {Country: "JP", Region: "JP-13", ASN: 64500, ASNOrg: "Example Net"},
	"203.0.113.0":  {Country: "US", Region: "US-NY", ASN: 64501, ASNOrg: "Other ISP"},
}

type fixture struct {
	k   *testkit.Kit
	s   *accesshistory.Service
	ctx context.Context
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	k := testkit.New(t)
	return &fixture{k: k, ctx: context.Background(), s: &accesshistory.Service{Storage: k.Storage, GeoIP: testGeo, Crypter: k.Crypter,
		Clock: k.Clock, Config: accesshistory.Config{Retention: 90 * 24 * time.Hour, Batch: 2}}}
}

func (f *fixture) record(t *testing.T, e audit.Event) {
	t.Helper()
	if e.Result == "" {
		e.Result = audit.ResultSuccess
	}
	e.RealmID = f.k.RealmID
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, f.k.Clock, e)
		return err
	})
	f.k.Clock.Advance(time.Second)
}

func (f *fixture) list(t *testing.T, userID string, q accesshistory.Query) ([]accesshistory.Entry, string) {
	t.Helper()
	if q.Limit == 0 {
		q.Limit = 100
	}
	var out []accesshistory.Entry
	var next string
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		var err error
		out, next, err = f.s.List(ctx, tx, f.k.RealmID, userID, q)
		return err
	})
	return out, next
}

func user(pid string) audit.Actor { return audit.Actor{Type: "user", ID: pid} }

// 監査ログのログイン・サービスの利用・なりすまし・兆候から履歴を作る。サービスの利用は、交換の要求（連携先のサーバー）では
// なく、同じ系列のログインの接続元と端末を写す。
func TestProjectFromAuditLog(t *testing.T) {
	f := newFixture(t)
	u, op := f.k.SeedUser(t), f.k.SeedUser(t)
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", IP: "198.51.100.10", UserAgent: chromeWindows,
		Details: map[string]any{"amr": []any{"pwd", "otp"}, "sid": "ses_A", "device_id": "dev_1"}})
	// 2要素目を待つセッション・バックチャネル・失敗・本人のいないイベントは履歴にしない。
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_P", IP: "198.51.100.10",
		Details: map[string]any{"restriction": "second_factor", "sid": "ses_P"}})
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_B", Details: map[string]any{"backchannel": true}})
	f.record(t, audit.Event{Type: "login.failed", Result: audit.ResultFailure, Actor: audit.Actor{Type: "anonymous"}, IP: "203.0.113.9"})
	f.record(t, audit.Event{Type: "session.created", Actor: user("usr_gone"), SessionID: "ses_G", Details: map[string]any{"sid": "ses_G"}})
	f.record(t, audit.Event{Type: "oidc.authorized", Actor: user(u.PublicID), SessionID: "ses_A", IP: "10.0.0.1", UserAgent: "Go-http-client/2.0",
		Details: map[string]any{"client_id": "cli_shop", "scopes": []any{"openid"}}})
	f.record(t, audit.Event{Type: "oidc.impersonated", Actor: user(op.PublicID), SessionID: "ses_OP", IP: "203.0.113.50",
		Details: map[string]any{"client_id": "cli_support", "user_id": u.PublicID}})
	f.record(t, audit.Event{Type: "session.anomaly_detected", Actor: user(u.PublicID), SessionID: "ses_A2", IP: "203.0.113.7", UserAgent: safariMac,
		Details: map[string]any{"signal": "country_changed", "sid": "ses_A", "user_id": u.PublicID}})

	n, err := f.s.Flush(f.ctx)
	if err != nil || n != 4 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	es, next := f.list(t, u.ID, accesshistory.Query{})
	if len(es) != 4 || next != "" {
		t.Fatalf("entries = %d (next %q): %+v", len(es), next, es)
	}
	odd, proxy, svc, login := es[0], es[1], es[2], es[3]
	if login.Kind != accesshistory.KindLogin || login.SID != "ses_A" || login.DeviceID != "dev_1" || login.SessionID != "ses_A" ||
		login.Network != "198.51.100.0/24" || login.Browser != "Chrome on Windows" || login.Country != "JP" || login.Region != "JP-13" ||
		login.ASN != 64500 || login.ASNOrg != "Example Net" || len(login.Methods) != 2 || login.Proxy || login.Unusual || login.Inherited {
		t.Errorf("login = %+v", login)
	}
	if svc.Kind != accesshistory.KindService || svc.ClientID != "cli_shop" || svc.SID != "ses_A" || !svc.Inherited ||
		svc.Network != "198.51.100.0/24" || svc.Browser != "Chrome on Windows" || svc.Region != "JP-13" || svc.DeviceID != "dev_1" {
		t.Errorf("service = %+v", svc)
	}
	if proxy.Kind != accesshistory.KindService || !proxy.Proxy || proxy.SID != "" || proxy.ClientID != "cli_support" ||
		proxy.ActorID != op.PublicID || proxy.Network != "" || proxy.Country != "" {
		t.Errorf("proxy = %+v", proxy)
	}
	if odd.Kind != accesshistory.KindAnomaly || !odd.Unusual || odd.SID != "ses_A" || odd.SessionID != "ses_A2" || odd.Signal != "country_changed" ||
		odd.Network != "203.0.113.0/24" || odd.Country != "US" || odd.Browser != "Safari on macOS" || odd.DeviceID != "" {
		t.Errorf("anomaly = %+v", odd)
	}
	// 運営者の履歴には何も作らない。
	if es, _ := f.list(t, op.ID, accesshistory.Query{}); len(es) != 0 {
		t.Errorf("operator entries = %+v", es)
	}
	// 絞り込みとページ送り。
	if es, _ := f.list(t, u.ID, accesshistory.Query{Kind: accesshistory.KindService}); len(es) != 2 {
		t.Errorf("service only = %d", len(es))
	}
	if es, _ := f.list(t, u.ID, accesshistory.Query{ProxyOnly: true}); len(es) != 1 || !es[0].Proxy {
		t.Errorf("proxy only = %+v", es)
	}
	if es, _ := f.list(t, u.ID, accesshistory.Query{UnusualOnly: true}); len(es) != 1 || es[0].Kind != accesshistory.KindAnomaly {
		t.Errorf("unusual only = %+v", es)
	}
	page, next := f.list(t, u.ID, accesshistory.Query{Limit: 3})
	if len(page) != 3 || next == "" || next == strconv.FormatInt(page[2].Seq, 10) {
		t.Fatalf("page 1 = %d, next %q", len(page), next)
	}
	if rest, more := f.list(t, u.ID, accesshistory.Query{Limit: 3, After: next}); len(rest) != 1 || more != "" || rest[0].ID != login.ID {
		t.Errorf("page 2 = %+v, next %q", rest, more)
	}
	// ほかの人のカーソルは読めない。
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		if _, _, err := f.s.List(ctx, tx, f.k.RealmID, op.ID, accesshistory.Query{After: next}); !errors.Is(err, accesshistory.ErrInvalidCursor) {
			t.Errorf("other's cursor: %v", err)
		}
		return nil
	})
}

// 読み直しても同じイベントから 2 度作らない（再起動・複数のインスタンス）。続きは最後の行の次から読む。
func TestProjectIdempotent(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	login := audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", IP: "198.51.100.1", Details: map[string]any{"sid": "ses_A"}}
	f.record(t, login)
	if n, err := f.s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	// 別のインスタンスが先頭から読み直す。
	other := &accesshistory.Service{Storage: f.k.Storage, Crypter: f.k.Crypter, Clock: f.k.Clock}
	f.record(t, login)
	if _, err := other.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if es, _ := f.list(t, u.ID, accesshistory.Query{}); len(es) != 2 {
		t.Fatalf("entries = %d", len(es))
	}
	var count int
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		var err error
		count, err = tx.AccessHistory().Count(ctx)
		return err
	})
	if count != 2 {
		t.Errorf("count = %d", count)
	}
}

// GeoIP が落ちていても履歴は作る（地域と回線を付けないだけ）。退会した（鍵を消した）ユーザーの行は作らず、読めない行は飛ばす。
func TestProjectDegrades(t *testing.T) {
	f := newFixture(t)
	u, gone := f.k.SeedUser(t), f.k.SeedUser(t)
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", IP: "192.0.2.10", Details: map[string]any{"sid": "ses_A"}})
	f.record(t, audit.Event{Type: "session.created", Actor: user(gone.PublicID), SessionID: "ses_B", IP: "198.51.100.1", Details: map[string]any{"sid": "ses_B"}})
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error { return tx.DataKeys().Delete(ctx, gone.ID) })
	if n, err := f.s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	es, _ := f.list(t, u.ID, accesshistory.Query{})
	if len(es) != 1 || es[0].Network != "192.0.2.0/24" || es[0].Country != "" {
		t.Fatalf("entries = %+v", es)
	}
	// 作った後に鍵を消しても、照会は失敗しない。
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error { return tx.DataKeys().Delete(ctx, u.ID) })
	if es, _ := f.list(t, u.ID, accesshistory.Query{}); len(es) != 0 {
		t.Errorf("after shredding = %+v", es)
	}
}

// 保持期間を過ぎた履歴は消し、保持期間より前の監査ログからは作らない。
func TestRetention(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", Details: map[string]any{"sid": "ses_A"}})
	if n, err := f.s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_B", Details: map[string]any{"sid": "ses_B"}})
	f.k.Clock.Advance(91 * 24 * time.Hour)
	if n, err := f.s.Flush(f.ctx); err != nil || n != 0 {
		t.Fatalf("flush of old events = %d, %v", n, err)
	}
	if n, err := f.s.Purge(f.ctx); err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	if es, _ := f.list(t, u.ID, accesshistory.Query{}); len(es) != 0 {
		t.Errorf("after purge = %+v", es)
	}
}

// 統合済み・削除済みのユーザーの行は作らない（統合で消した履歴を、遅れて読んだイベントから作り直さない）。
func TestProjectSkipsInactiveUsers(t *testing.T) {
	f := newFixture(t)
	merged, into := f.k.SeedUser(t), f.k.SeedUser(t)
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		return tx.Users().SetMerged(ctx, f.k.RealmID, merged.ID, into.ID, f.k.Clock.Now())
	})
	f.record(t, audit.Event{Type: "session.created", Actor: user(merged.PublicID), SessionID: "ses_M", Details: map[string]any{"sid": "ses_M"}})
	if n, err := f.s.Flush(f.ctx); err != nil || n != 0 {
		t.Fatalf("flush = %d, %v", n, err)
	}
}

// 1 件のイベントが続けて失敗しても、maxAttempts 回で飛ばして後ろのイベントから作る。
func TestProjectSkipsPoisonEvent(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	// 同じ系列のログインの行が壊れている（復号はできるが JSON でない）。
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		ct, err := f.k.Crypter.Encrypt(ctx, tx.DataKeys(), u.ID, []byte("{broken"), "authn.access_history."+u.ID)
		if err != nil {
			return err
		}
		return tx.AccessHistory().Add(ctx, port.AccessHistoryEntry{ID: "ach_broken", RealmID: f.k.RealmID, UserID: u.ID, Seq: -1,
			Kind: accesshistory.KindLogin, SID: "ses_X", Data: ct, OccurredAt: f.k.Clock.Now()})
	})
	// 読み始めを監査ログの先頭にする（壊れた行は監査ログのどのイベントより前に置く）。
	s := &accesshistory.Service{Storage: f.k.Storage, Crypter: f.k.Crypter, Clock: f.k.Clock, Config: accesshistory.Config{Batch: 10}}
	f.record(t, audit.Event{Type: "oidc.authorized", Actor: user(u.PublicID), SessionID: "ses_X", Details: map[string]any{"client_id": "cli_a"}})
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_Y", Details: map[string]any{"sid": "ses_Y"}})
	s.SetNext(1)
	for i := 1; i < 3; i++ {
		if _, err := s.Flush(f.ctx); err == nil {
			t.Fatalf("attempt %d succeeded", i)
		}
	}
	if n, err := s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("third attempt = %d, %v", n, err)
	}
	es, _ := f.list(t, u.ID, accesshistory.Query{Kind: accesshistory.KindLogin})
	if len(es) != 1 || es[0].SID != "ses_Y" {
		t.Fatalf("logins = %+v", es) // 壊れた行は照会で飛ばし、後ろのログインは作られている
	}
}

// flaky は書き込みのトランザクションを fail 回だけ失敗させる Storage（Storage の障害）。
type flaky struct {
	port.Storage
	fail int
}

func (f *flaky) Tx(ctx context.Context, fn func(context.Context, port.Tx) error) error {
	return f.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		before, _ := tx.AccessHistory().Count(ctx)
		if err := fn(ctx, tx); err != nil {
			return err
		}
		if n, _ := tx.AccessHistory().Count(ctx); n > before && f.fail > 0 {
			f.fail--
			return errors.New("storage down")
		}
		return nil
	})
}

// Storage の障害では、何度失敗してもイベントを飛ばさない。
func TestProjectRetriesStorageFailures(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	st := &flaky{Storage: f.k.Storage, fail: 5}
	s := &accesshistory.Service{Storage: st, Crypter: f.k.Crypter, Clock: f.k.Clock}
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", Details: map[string]any{"sid": "ses_A"}})
	for i := range 5 {
		if _, err := s.Flush(f.ctx); err == nil {
			t.Fatalf("attempt %d succeeded", i+1)
		}
	}
	if n, err := s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("after recovery = %d, %v", n, err)
	}
}

// shared は複数のインスタンスで共有する EphemeralStore のふり（Incr だけ）。
type shared struct {
	port.EphemeralStore
	mu sync.Mutex
	n  map[string]int64
}

func (s *shared) Incr(_ context.Context, key string, _ time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.n[key]++
	return s.n[key], nil
}

func (*shared) Shared() bool { return true }

func TestProjectOneInstanceAtATime(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	cache := &shared{n: map[string]int64{}}
	a := &accesshistory.Service{Storage: f.k.Storage, Cache: cache, Crypter: f.k.Crypter, Clock: f.k.Clock}
	b := &accesshistory.Service{Storage: f.k.Storage, Cache: cache, Crypter: f.k.Crypter, Clock: f.k.Clock}
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", Details: map[string]any{"sid": "ses_A"}})
	if n, err := a.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("a = %d, %v", n, err)
	}
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_B", Details: map[string]any{"sid": "ses_B"}})
	if n, err := b.Flush(f.ctx); err != nil || n != 0 {
		t.Fatalf("b in a's slot = %d, %v", n, err)
	}
	// 次の時間枠は先に来た b が持ち、a の書いた所の続きから読む。
	f.k.Clock.Advance(time.Minute)
	if n, err := b.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("b in the next slot = %d, %v", n, err)
	}
	if n, err := a.Flush(f.ctx); err != nil || n != 0 {
		t.Fatalf("a in b's slot = %d, %v", n, err)
	}
	// 履歴にならないイベントの後で持ち主が変わっても、読んだ位置を引き継ぐ（a は b の読んだ所の次から読む）。
	f.record(t, audit.Event{Type: "user.updated", Actor: user(u.PublicID)})
	if _, err := b.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.k.Clock.Advance(time.Minute)
	if _, err := a.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got, want := accesshistory.Next(a), accesshistory.Next(b); got != want {
		t.Errorf("a resumes at %d, b had read to %d", got, want)
	}
	// 無効にして履歴を消した後は、残っている位置を使わずに作り直す。
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error { _, err := tx.AccessHistory().Purge(ctx, 100); return err })
	c := &accesshistory.Service{Storage: f.k.Storage, Cache: cache, Crypter: f.k.Crypter, Clock: f.k.Clock}
	f.k.Clock.Advance(time.Minute)
	if n, err := c.Flush(f.ctx); err != nil || n != 2 {
		t.Errorf("rebuild = %d, %v", n, err)
	}
}

func TestProjectHandoffKeepsTheFailureCount(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	cache := &shared{n: map[string]int64{}}
	st := &flaky{Storage: f.k.Storage, fail: 1 << 30}
	a := &accesshistory.Service{Storage: st, Cache: cache, Crypter: f.k.Crypter, Clock: f.k.Clock}
	b := &accesshistory.Service{Storage: st, Cache: cache, Crypter: f.k.Crypter, Clock: f.k.Clock}
	// 前のイベントで 1 度失敗してから進んでも、次のイベントの回数は 1 から数えて記録する。
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_0", Details: map[string]any{"sid": "ses_0"}})
	st.fail = 1
	if _, err := a.Flush(f.ctx); err == nil {
		t.Fatal("first attempt succeeded")
	}
	if n, err := a.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("retry = %d, %v", n, err)
	}
	st.fail = 1 << 30
	f.k.Clock.Advance(time.Minute)
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", Details: map[string]any{"sid": "ses_A"}})
	// 枠ごとに持ち主が入れ替わっても、失敗の回数は通しで数え、上限で飛ばす。
	for i := range accesshistory.MaxOtherAttempts {
		s := a
		if i%2 == 1 {
			s = b
		}
		_, err := s.Flush(f.ctx)
		if last := i == accesshistory.MaxOtherAttempts-1; (err == nil) != last {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
		f.k.Clock.Advance(time.Minute)
	}
}

func TestProjectOldLoginEventsUseTheLineage(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	now := f.k.Clock.Now()
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		return tx.Sessions().Create(ctx, port.Session{ID: "ses_new", SID: "ses_orig", RealmID: f.k.RealmID, PrincipalType: port.PrincipalUser,
			PrincipalID: u.ID, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)})
	})
	// sid の無い古いイベント。セッションが残っていれば系列を引き、消えていれば空のままにする。
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_new"})
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_gone"})
	if _, err := f.s.Flush(f.ctx); err != nil {
		t.Fatal(err)
	}
	es, _ := f.list(t, u.ID, accesshistory.Query{})
	if len(es) != 2 || es[0].SID != "" || es[1].SID != "ses_orig" {
		t.Fatalf("entries = %+v", es)
	}
}

func TestProjectResumesAfterRestart(t *testing.T) {
	f := newFixture(t)
	u := f.k.SeedUser(t)
	f.record(t, audit.Event{Type: "session.created", Actor: user(u.PublicID), SessionID: "ses_A", Details: map[string]any{"sid": "ses_A"}})
	f.record(t, audit.Event{Type: "user.updated", Actor: user(u.PublicID)})
	if n, err := f.s.Flush(f.ctx); err != nil || n != 1 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	// 保持期間が過ぎて履歴が空になっても、再起動した後は読んだ位置から続ける（監査ログを先頭から読み直さない）。
	f.k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		_, err := tx.AccessHistory().PurgeBefore(ctx, f.k.Clock.Now().Add(time.Hour), 100)
		return err
	})
	s := &accesshistory.Service{Storage: f.k.Storage, Crypter: f.k.Crypter, Clock: f.k.Clock}
	if n, err := s.Flush(f.ctx); err != nil || n != 0 {
		t.Fatalf("after restart = %d, %v", n, err)
	}
	if got, want := accesshistory.Next(s), accesshistory.Next(f.s); got != want {
		t.Errorf("resumes at %d, want %d", got, want)
	}
}
