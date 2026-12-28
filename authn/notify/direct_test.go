package notify_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/internal/testkit"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

type mailer struct {
	err  error
	got  []port.Delivery
	hook func()
}

func (*mailer) Notify(context.Context, port.Notification) error { panic("Notify is not used") }

func (m *mailer) Deliver(_ context.Context, _ port.Notification, d port.Delivery) error {
	m.got = append(m.got, d)
	if m.hook != nil {
		m.hook()
	}
	return m.err
}

type directEnv struct {
	*testkit.Kit
	svc *notify.Service
	m   *mailer
}

func newDirect(t *testing.T) *directEnv {
	k := testkit.New(t)
	return &directEnv{Kit: k, svc: &notify.Service{Cache: k.Cache, Crypter: k.Crypter, Clock: k.Clock}, m: &mailer{}}
}

// relay は1つのインスタンスの Relay を作る。
func (e *directEnv) relay() *eventlog.Relay {
	d := &notify.Direct{Notifier: e.m, Service: e.svc, Storage: e.Storage,
		Issuer: func(context.Context, port.Tx, string) (string, error) { return "https://id.example.com", nil }}
	return &eventlog.Relay{Storage: e.Storage, Topic: notify.Topic, Deliver: d.Deliver, Clock: e.Clock}
}

func (e *directEnv) add(t *testing.T, to string, ttl time.Duration) {
	t.Helper()
	e.Tx(t, func(ctx context.Context, tx port.Tx) error {
		var sec *notify.Secret
		if to != "" {
			sec = &notify.Secret{To: to, Code: "123456", Token: "tok", ExpiresAt: e.Clock.Now().Add(ttl)}
		}
		_, err := e.svc.Enqueue(ctx, tx, port.Notification{Type: notify.TypeMagicLink, RealmID: e.RealmID}, sec)
		return err
	})
}

func (e *directEnv) pending(t *testing.T) (n int) {
	t.Helper()
	e.Tx(t, func(ctx context.Context, tx port.Tx) error {
		ms, err := tx.Outbox().Pending(ctx, notify.Topic, 1000)
		n = len(ms)
		return err
	})
	return n
}

func flush(t *testing.T, r *eventlog.Relay, want int) {
	t.Helper()
	if n, err := r.Flush(context.Background()); err != nil || n != want {
		t.Fatalf("Flush = %d, %v (want %d)", n, err, want)
	}
}

func TestDirectSendsOnce(t *testing.T) {
	e := newDirect(t)
	e.add(t, "a@example.com", time.Hour)
	other := e.relay()
	// 送っている間に別のインスタンスが同じ通知を読んでも、送らず、配送済みにもしない。
	e.m.hook = func() {
		e.m.hook = nil
		flush(t, other, 0)
	}
	flush(t, e.relay(), 1)
	flush(t, other, 0)
	if len(e.m.got) != 1 || e.m.got[0] != (port.Delivery{To: "a@example.com", Code: "123456", Token: "tok", Issuer: "https://id.example.com"}) {
		t.Fatalf("got %+v", e.m.got)
	}
}

// 送り先の障害では秘密を失わず、間を空けて同じ通知を送り直す。
func TestDirectRetriesOutage(t *testing.T) {
	e := newDirect(t)
	e.add(t, "a@example.com", time.Hour)
	e.add(t, "b@example.com", time.Hour)
	r := e.relay()
	e.m.err = errors.New("connection refused")
	if _, err := r.Flush(context.Background()); err == nil {
		t.Fatal("no error")
	}
	// 間を空けている間は送らず、失敗のまま返す（障害がメトリクスで隠れない）。
	if _, err := r.Flush(context.Background()); err == nil || len(e.m.got) != 1 {
		t.Fatalf("attempts = %d", len(e.m.got))
	}
	e.m.err = nil
	e.Clock.Advance(time.Second)
	flush(t, r, 2)
	if len(e.m.got) != 3 || e.pending(t) != 0 {
		t.Fatalf("got %+v", e.m.got)
	}
}

// 拒否された宛先は捨て、ほかの通知を止めない。
func TestDirectRejected(t *testing.T) {
	e := newDirect(t)
	e.add(t, "a@example.com", time.Hour)
	e.add(t, "", 0) // 宛先なし（index_only）
	e.add(t, "b@example.com", time.Hour)
	e.m.err = port.ErrDeliveryRejected
	flush(t, e.relay(), 3)
	if len(e.m.got) != 2 {
		t.Fatalf("got %+v", e.m.got)
	}
}

// 一時的に断られた通知だけを後で送り直し、続くなら諦める。
func TestDirectDeferred(t *testing.T) {
	e := newDirect(t)
	e.add(t, "a@example.com", 24*time.Hour)
	r := e.relay()
	e.m.err = port.ErrDeliveryDeferred
	flush(t, r, 0)
	e.m.err = nil
	e.add(t, "b@example.com", time.Hour)
	flush(t, r, 1)
	if len(e.m.got) != 2 || e.m.got[1].To != "b@example.com" {
		t.Fatalf("got %+v", e.m.got)
	}
	e.m.err = port.ErrDeliveryDeferred
	for range 100 {
		e.Clock.Advance(2*time.Minute + time.Second)
		if _, err := r.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if len(e.m.got) != 31 || e.pending(t) != 0 {
		t.Fatalf("attempts = %d, pending = %d", len(e.m.got), e.pending(t))
	}
}

func TestDirectExpired(t *testing.T) {
	e := newDirect(t)
	e.add(t, "a@example.com", time.Minute)
	e.Clock.Advance(time.Minute)
	flush(t, e.relay(), 1)
	if len(e.m.got) != 0 {
		t.Fatalf("got %+v", e.m.got)
	}
}
