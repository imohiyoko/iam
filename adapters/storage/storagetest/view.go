package storagetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 読むだけのトランザクション（port.Storage の View。ADR 0166）。

func viewRealm(slug string) port.Realm {
	return port.Realm{ID: id.New(id.Realm), Slug: slug, Settings: []byte(`{}`), CreatedAt: T0}
}

// 先に返った Tx の結果が見え、fn の誤りはそのまま返る。
func testView(t *testing.T, h Harness) {
	ctx := context.Background()
	s := h.New(t, clock.NewFake(T0))
	r := viewRealm("view")
	mustTx(t, s, func(ctx context.Context, tx port.Tx) error { return tx.Realms().Create(ctx, r) })
	if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error {
		got, err := tx.Realms().GetBySlug(ctx, "view")
		if err == nil && got.ID != r.ID {
			t.Errorf("realm = %q, want %q", got.ID, r.ID)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := tx.Realms().GetBySlug(ctx, "none")
		return err
	}); !errors.Is(err, errs.NotFound) {
		t.Fatalf("err = %v, want not found", err)
	}
}

// View の中の書き込みは、fn が誤りを捨てても失敗するか何も残らない。後のトランザクションにも影響しない。
func testViewRejectsWrites(t *testing.T, h Harness) {
	ctx := context.Background()
	s := h.New(t, clock.NewFake(T0))
	if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error { return tx.Realms().Create(ctx, viewRealm("a")) }); err == nil {
		t.Error("a write in View succeeded")
	}
	_ = s.View(ctx, func(ctx context.Context, tx port.Tx) error {
		_ = tx.Realms().Create(ctx, viewRealm("b"))
		return nil
	})
	mustTx(t, s, func(ctx context.Context, tx port.Tx) error {
		rs, err := tx.Realms().List(ctx)
		if len(rs) != 0 {
			t.Errorf("realms written in View: %v", rs)
		}
		if err != nil {
			return err
		}
		return tx.Realms().Create(ctx, viewRealm("c"))
	})
}

// 書き込みの途中の Tx があっても View は待たずに進み、確定した内容だけを、始めから終わりまで同じに読む。
// Storage が Serial なら（インメモリの参照実装）飛ばす。
func testViewDoesNotWaitForTx(t *testing.T, h Harness) {
	if h.Serial {
		t.Skip("this storage runs one transaction at a time")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := h.New(t, clock.NewFake(T0))
	exists := func(ctx context.Context, tx port.Tx) bool {
		_, err := tx.Realms().GetBySlug(ctx, "w")
		if err != nil && !errors.Is(err, errs.NotFound) {
			t.Error(err)
		}
		return err == nil
	}
	view := func(fn func(ctx context.Context, tx port.Tx)) {
		t.Helper()
		if err := s.View(ctx, func(ctx context.Context, tx port.Tx) error { fn(ctx, tx); return nil }); err != nil {
			t.Fatal(err)
		}
	}
	wrote, finish, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		done <- s.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
			if err := tx.Realms().Create(ctx, viewRealm("w")); err != nil {
				return err
			}
			close(wrote)
			select {
			case <-finish:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-wrote:
	case err := <-done:
		t.Fatalf("Tx: %v", err)
	}
	view(func(ctx context.Context, tx port.Tx) {
		if exists(ctx, tx) {
			t.Error("View read an uncommitted write")
		}
		close(finish)
		if err := <-done; err != nil {
			t.Errorf("Tx: %v", err)
		}
		if exists(ctx, tx) {
			t.Error("the snapshot of View changed while it was running")
		}
	})
	view(func(ctx context.Context, tx port.Tx) {
		if !exists(ctx, tx) {
			t.Error("View does not see a committed write")
		}
	})
}

func mustTx(t *testing.T, s port.Storage, fn func(context.Context, port.Tx) error) {
	t.Helper()
	if err := s.Tx(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}
