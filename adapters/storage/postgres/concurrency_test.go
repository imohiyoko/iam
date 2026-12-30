package postgres

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

var t0 = time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)

func openLimited(t *testing.T, conns int) *Storage {
	t.Helper()
	s, err := Open(context.Background(), testDSN(t), Options{AutoMigrate: true, MaxOpenConns: conns})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// 書き込みの順番を待つ Tx が接続の上限より多くても、View は進む（ADR 0166）。待っている Tx は ctx で止められる。
func TestViewProceedsWhileWritersQueue(t *testing.T) {
	s := openLimited(t, 4)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	holding, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.Tx(ctx, func(context.Context, port.Tx) error { close(holding); <-release; return nil }); err != nil {
			t.Error(err)
		}
	})
	<-holding
	waiting, stop := context.WithCancel(ctx)
	var waiters sync.WaitGroup
	for range 20 {
		waiters.Go(func() {
			err := s.Tx(waiting, func(context.Context, port.Tx) error { t.Error("a waiting Tx ran"); return nil })
			if err == nil {
				t.Error("a canceled Tx succeeded")
			}
		})
	}
	time.Sleep(100 * time.Millisecond) // 待ちに入らせる
	for range 10 {
		if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error { _, err := tx.Realms().List(ctx); return err }); err != nil {
			t.Fatal(err)
		}
	}
	stop()
	waiters.Wait() // ロックを持つ Tx が終わる前に、すべて止まる
	close(release)
	wg.Wait()
	// 待ちを止めた後も、書き込みは続けられる。
	if err := s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		return tx.Outbox().Add(ctx, port.OutboxMessage{ID: "m", Topic: "t", CreatedAt: t0})
	}); err != nil {
		t.Fatal(err)
	}
}

// まとめて送った文の途中が失敗したら、そのまとまりだけを取り消し、同じトランザクションを続けられる。
func TestBatchFailureKeepsTransaction(t *testing.T) {
	s := openLimited(t, 0)
	ctx := context.Background()
	first, err := audit.Next(nil, audit.Event{ID: "evt_1", Version: 1, Type: "a", Result: audit.ResultSuccess, RealmID: "rlm", Time: t0,
		Actor: audit.Actor{Type: "user", ID: "usr_1"}, Details: map[string]any{"user_id": "usr_2"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		if err := tx.Audit().Append(ctx, first); err != nil {
			return err
		}
		if err := tx.Audit().Append(ctx, first); !errors.Is(err, errs.Conflict) {
			t.Errorf("second append: %v, want conflict", err)
		}
		if err := tx.Outbox().Add(ctx, port.OutboxMessage{ID: "a", Topic: "t", CreatedAt: t0}); err != nil {
			return err
		}
		if err := tx.Outbox().Add(ctx, port.OutboxMessage{ID: "b", Topic: "t", CreatedAt: t0}); err != nil {
			return err
		}
		return tx.Outbox().MarkDelivered(ctx, []string{"a", "none"}, t0)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error {
		rs, err := tx.Audit().Scan(ctx, 1, 10)
		if err != nil {
			return err
		}
		if len(rs) != 1 {
			t.Errorf("audit records = %d, want 1", len(rs))
		}
		ms, err := tx.Outbox().Pending(ctx, "t", 10)
		if len(ms) != 1 || ms[0].ID != "b" {
			t.Errorf("pending = %v, want only b", ms)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// DB の再起動などでプールの接続が切れていても、次のトランザクションは取り直して進む。
func TestReconnectsAfterConnectionsAreLost(t *testing.T) {
	s := openLimited(t, 4)
	ctx := context.Background()
	list := func(ctx context.Context, tx port.Tx) error { _, err := tx.Realms().List(ctx); return err }
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			_ = s.View(ctx, func(ctx context.Context, tx port.Tx) error { time.Sleep(50 * time.Millisecond); return list(ctx, tx) })
		})
	}
	wg.Wait()
	_, _ = s.DB().Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()`)
	time.Sleep(1100 * time.Millisecond) // pgx は 1 秒より長く使っていない接続を、使う前に確かめる
	if err := s.Tx(ctx, list); err != nil {
		t.Errorf("Tx: %v", err)
	}
	if err := s.View(ctx, list); err != nil {
		t.Errorf("View: %v", err)
	}
}

// 同じトランザクションの中で覚えた鍵と監査ログの最後のレコードは、自分の書き込みと食い違わない（ADR 0166）。
func TestTxMemoFollowsOwnWrites(t *testing.T) {
	s := openLimited(t, 0)
	ctx := context.Background()
	event := func(id string) audit.Event {
		return audit.Event{ID: id, Version: 1, Type: "a", Result: audit.ResultSuccess, RealmID: "rlm", Time: t0, Actor: audit.Actor{Type: "system"}}
	}
	if err := s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		for name, keys := range map[string]port.DataKeyRepo{"data": tx.DataKeys(), "audit": tx.AuditKeys()} {
			for _, v := range []string{"1", "2"} { // 消して作り直しても、新しい鍵を読む
				if err := keys.Create(ctx, port.DataKey{UserID: "u", WrappedKey: []byte(v), KeyID: "k", CreatedAt: t0}); err != nil {
					return err
				}
				for range 2 {
					if k, err := keys.Get(ctx, "u"); err != nil || string(k.WrappedKey) != v {
						t.Errorf("%s key = %q, %v; want %q", name, k.WrappedKey, err, v)
					}
				}
				if err := keys.Delete(ctx, "u"); err != nil {
					return err
				}
				if _, err := keys.Get(ctx, "u"); !errors.Is(err, errs.NotFound) {
					t.Errorf("deleted %s key: %v", name, err)
				}
			}
		}
		for i, id := range []string{"evt_1", "evt_2", "evt_3"} {
			last, err := tx.Audit().Last(ctx)
			if err != nil {
				return err
			}
			if (last == nil) != (i == 0) || (last != nil && last.Seq != int64(i)) {
				t.Errorf("last before %s = %+v", id, last)
			}
			r, err := audit.Next(last, event(id))
			if err != nil {
				return err
			}
			if err := tx.Audit().Append(ctx, r); err != nil {
				return err
			}
			// 失敗した追記は、最後のレコードを変えない。
			if err := tx.Audit().Append(ctx, r); !errors.Is(err, errs.Conflict) {
				t.Errorf("duplicate append: %v", err)
			}
			if got, err := tx.Audit().Last(ctx); err != nil || got.Seq != r.Seq || string(got.Hash) != string(r.Hash) {
				t.Errorf("last after %s = %+v, %v", id, got, err)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
