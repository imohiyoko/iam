package session_test

import (
	"context"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/internal/testkit"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// lineageEvents は監査ログのうち sid の系列のイベントを、書いた順に返す。
func lineageEvents(t *testing.T, k *testkit.Kit, sid string) []audit.Event {
	t.Helper()
	var out []audit.Event
	k.Tx(t, func(ctx context.Context, tx port.Tx) error {
		recs, err := tx.Audit().Scan(ctx, 1, 1000)
		if err != nil {
			return err
		}
		for _, r := range recs {
			e, err := audit.Unmarshal(r.Payload)
			if err != nil {
				return err
			}
			if e.SID == sid {
				out = append(out, e)
			}
		}
		return nil
	})
	return out
}

func ended(t *testing.T, k *testkit.Kit, sid string) []audit.Event {
	t.Helper()
	var out []audit.Event
	for _, e := range lineageEvents(t, k, sid) {
		if e.Type == session.EventEnded {
			out = append(out, e)
		}
	}
	return out
}

func fire(t *testing.T, k *testkit.Kit, m *session.Manager) {
	t.Helper()
	sch := &eventlog.Scheduler{Storage: k.Storage, Clock: k.Clock, Handlers: map[string]eventlog.Handler{session.EventEnded: m.EndDue}}
	if _, err := sch.Fire(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// 不変条件：ログインからログアウトまで、ID を入れ替えても同じ sid でたどれ、終わりは1回だけ残る（ADR 0136）。
func TestLineageTracedToLogout(t *testing.T) {
	k, m, u := setup(t)
	ctx := context.Background()
	is := issue(t, k, m, u, "")
	k.Clock.Advance(cfg.RotationInterval)
	next, err := m.Rotate(ctx, k.RealmID, is.Session.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	me := audit.Actor{Type: "user", ID: u.PublicID}
	if err := m.Revoke(ctx, k.RealmID, next.Session.ID, u.ID, session.ReasonLogout, me, "req_1"); err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range lineageEvents(t, k, is.Session.SID) {
		types = append(types, e.Type)
	}
	want := []string{"session.created", "session.rotated", "session.revoked", session.EventEnded}
	if len(types) != len(want) {
		t.Fatalf("events = %v, want %v", types, want)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("events = %v, want %v", types, want)
		}
	}
	e := ended(t, k, is.Session.SID)[0]
	if e.Details["reason"] != session.ReasonLogout || e.Actor != me || e.SessionID != next.Session.ID || e.RequestID != "req_1" || e.Details["user_id"] != u.PublicID {
		t.Fatalf("ended = %+v", e)
	}
	// 予約した期限が来ても、終わった系列をもう一度は記録しない。
	k.Clock.Advance(cfg.AbsoluteLifetime)
	fire(t, k, m)
	if n := len(ended(t, k, is.Session.SID)); n != 1 {
		t.Fatalf("session.ended recorded %d times", n)
	}
}

// 期限による終わりも、期限の時刻と理由つきで1回だけ残る。使われて期限が延びたら予約し直す。
func TestLineageEndsByTime(t *testing.T) {
	k, m, u := setup(t)
	idle := issue(t, k, m, u, "")
	used := issue(t, k, m, u, "")
	lastSeen := k.Clock.Now().Add(cfg.IdleTimeout - time.Hour)
	k.Clock.Set(lastSeen)
	mustValid(t, m, k.RealmID, used.Token)

	k.Clock.Advance(2 * time.Hour)
	fire(t, k, m)
	fire(t, k, m)
	es := ended(t, k, idle.Session.SID)
	if len(es) != 1 || es[0].Details["reason"] != session.ReasonIdle || es[0].Actor.Type != "system" ||
		es[0].Details["ended_at"] != idle.Session.AuthenticatedAt.Add(cfg.IdleTimeout).UTC().Format(time.RFC3339Nano) {
		t.Fatalf("idle = %+v", es)
	}
	if es := ended(t, k, used.Session.SID); len(es) != 0 {
		t.Fatalf("a session in use ended: %+v", es)
	}
	mustValid(t, m, k.RealmID, used.Token)

	for k.Clock.Now().Before(used.Session.ExpiresAt.Add(-24 * time.Hour)) {
		k.Clock.Advance(24 * time.Hour)
		mustValid(t, m, k.RealmID, used.Token)
		fire(t, k, m)
	}
	k.Clock.Set(used.Session.ExpiresAt.Add(time.Minute))
	fire(t, k, m)
	if es := ended(t, k, used.Session.SID); len(es) != 1 || es[0].Details["reason"] != session.ReasonExpired ||
		es[0].Details["ended_at"] != used.Session.ExpiresAt.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("expired = %+v", es)
	}
}

// 停止ではセッションが失効せず、解ければ同じ系列が続くので、終わりを記録しない。戻らない終わりは1回だけ残る。
func TestLineageSuspensionIsNotTheEnd(t *testing.T) {
	k, m, u := setup(t)
	is := issue(t, k, m, u, "")
	endUser := func(reason string) {
		k.Tx(t, func(ctx context.Context, tx port.Tx) error {
			return m.EndUserTx(ctx, tx, k.RealmID, u.ID, reason, "req_1")
		})
	}
	endUser(session.ReasonSuspended)
	endUser(session.ReasonValidity)
	if es := ended(t, k, is.Session.SID); len(es) != 0 {
		t.Fatalf("a suspension ended the lineage: %+v", es)
	}
	mustValid(t, m, k.RealmID, is.Token) // 解除の後
	endUser("merged")
	if _, err := m.RevokeAll(context.Background(), k.RealmID, u.ID, "", "credential_changed", audit.Actor{Type: "user", ID: "usr_operator"}, ""); err != nil {
		t.Fatal(err)
	}
	if es := ended(t, k, is.Session.SID); len(es) != 1 || es[0].Details["reason"] != "merged" || es[0].Actor.Type != "system" {
		t.Fatalf("ended = %+v", es)
	}
}

// 同じ系列でログインし直しても終わりにはせず、別の人のログインで置き換えたら元の系列を終える。
func TestLineageReplaced(t *testing.T) {
	k, m, u := setup(t)
	is := issue(t, k, m, u, "")
	re := issue(t, k, m, u, is.Token)
	if es := ended(t, k, is.Session.SID); len(es) != 0 {
		t.Fatalf("re-login ended the lineage: %+v", es)
	}
	issue(t, k, m, k.SeedUser(t), re.Token)
	if es := ended(t, k, is.Session.SID); len(es) != 1 {
		t.Fatalf("ended = %+v", es)
	}
}
