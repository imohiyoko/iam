package storagetest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 規約の版と同意の記録（ADR 0154）の契約。

func newTermsVersion(realmID, document, version string, effective time.Time) port.TermsVersion {
	return port.TermsVersion{ID: id.New(id.TermsVersion), PublicID: id.NewExternal(id.TermsVersion), RealmID: realmID, Document: document,
		Version: version, Title: "規約 " + version, URL: "https://example.com/" + version, EffectiveAt: effective, CreatedBy: "usr_x", CreatedAt: T0}
}

func testTerms(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, other := id.New(id.Realm), id.New(id.Realm)
	v1, v2, p1 := newTermsVersion(r, "tos", "1", T0), newTermsVersion(r, "tos", "2", T0.Add(time.Hour)), newTermsVersion(r, "privacy", "1", T0)
	v1.SHA256 = "ab"
	foreign := newTermsVersion(other, "tos", "1", T0)
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.Terms()
		for _, v := range []port.TermsVersion{v1, v2, p1, foreign} {
			if err := repo.CreateVersion(ctx, v); err != nil {
				return err
			}
		}
		if got, err := repo.GetVersion(ctx, r, v1.PublicID); err != nil || !reflect.DeepEqual(got, v1) {
			return fmt.Errorf("get = %+v, %v; want %+v", got, err, v1)
		}
		if err := notFound("get in another realm", second(repo.GetVersion(ctx, other, v1.PublicID))); err != nil {
			return err
		}
		// 文書の名前の順、その中で新しい順。
		if got, err := repo.ListVersions(ctx, r); err != nil || !reflect.DeepEqual(got, []port.TermsVersion{p1, v2, v1}) {
			return fmt.Errorf("list = %+v, %v", got, err)
		}
		// 取り下げは1度だけ効く。
		if err := notFound("retire in another realm", repo.RetireVersion(ctx, other, v2.ID, T0)); err != nil {
			return err
		}
		for _, at := range []time.Time{T0.Add(time.Minute), T0.Add(time.Hour)} {
			if err := repo.RetireVersion(ctx, r, v2.ID, at); err != nil {
				return err
			}
		}
		if got, err := repo.GetVersion(ctx, r, v2.PublicID); err != nil || got.RetiredAt == nil || !got.RetiredAt.Equal(T0.Add(time.Minute)) {
			return fmt.Errorf("retired = %+v, %v", got, err)
		}
		return nil
	})
	// 同じ文書の同じ版は重複（PostgreSQL ではトランザクションが使えなくなるので、別にする）。
	if err := s.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		return tx.Terms().CreateVersion(ctx, newTermsVersion(r, "tos", "1", T0))
	}); !errors.Is(err, errs.Conflict) {
		t.Fatalf("duplicate version: %v", err)
	}

	a, b := newUser(r), newUser(r)
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.Terms()
		for _, u := range []port.User{a, b} {
			if err := tx.Users().Create(ctx, u); err != nil {
				return err
			}
		}
		accept := func(user string, v port.TermsVersion, at time.Time, want bool) error {
			if ok, err := repo.Accept(ctx, port.TermsAcceptance{RealmID: r, UserID: user, VersionID: v.ID, AcceptedAt: at}); err != nil || ok != want {
				return fmt.Errorf("accept %s by %s = %v, %v; want %v", v.Version, user, ok, err, want)
			}
			return nil
		}
		list := func(user string, want ...port.TermsAcceptance) error {
			got, err := repo.ListAcceptances(ctx, r, user)
			if err != nil || len(got) != len(want) || (len(want) > 0 && !reflect.DeepEqual(got, want)) {
				return fmt.Errorf("acceptances of %s = %+v, %v; want %+v", user, got, err, want)
			}
			return nil
		}
		row := func(user string, v port.TermsVersion, at time.Time) port.TermsAcceptance {
			return port.TermsAcceptance{RealmID: r, UserID: user, VersionID: v.ID, AcceptedAt: at}
		}
		m := func(n int) time.Time { return T0.Add(time.Duration(n) * time.Minute) }
		for _, err := range []error{
			accept(a.ID, v1, m(3), true), accept(a.ID, v1, m(9), false), // 2度目は書き換えない
			accept(a.ID, p1, m(1), true), accept(a.ID, v2, m(5), true),
			accept(b.ID, v1, m(4), true), accept(b.ID, v2, m(2), true),
			list(a.ID, row(a.ID, p1, m(1)), row(a.ID, v1, m(3)), row(a.ID, v2, m(5))),
		} {
			if err != nil {
				return err
			}
		}
		if n, err := repo.Count(ctx); err != nil || n != 9 {
			return fmt.Errorf("count = %d, %v", n, err)
		}
		// 付け替え：両方が同意した版は早い方を残す。自分への付け替えは何もしない。
		if n, err := repo.MoveAcceptances(ctx, r, a.ID, a.ID); err != nil || n != 0 {
			return fmt.Errorf("move to itself = %d, %v", n, err)
		}
		if n, err := repo.MoveAcceptances(ctx, r, a.ID, b.ID); err != nil || n != 3 {
			return fmt.Errorf("move = %d, %v", n, err)
		}
		if err := list(a.ID); err != nil {
			return err
		}
		if err := list(b.ID, row(b.ID, p1, m(1)), row(b.ID, v2, m(2)), row(b.ID, v1, m(3))); err != nil {
			return err
		}
		// ユーザーの消去で消える。
		if err := accept(a.ID, v1, m(6), true); err != nil {
			return err
		}
		if err := tx.Users().Erase(ctx, r, b.ID, T0.Add(time.Hour)); err != nil {
			return err
		}
		if err := list(b.ID); err != nil {
			return err
		}
		if err := list(a.ID, row(a.ID, v1, m(6))); err != nil {
			return err
		}
		// 無効化の片付け：同意、版の順。
		for _, want := range []int{2, 2, 1, 0} {
			if n, err := repo.Purge(ctx, 2); err != nil || n != want {
				return fmt.Errorf("purge = %d, %v; want %d", n, err, want)
			}
		}
		if n, err := repo.Count(ctx); err != nil || n != 0 {
			return fmt.Errorf("count after purge = %d, %v", n, err)
		}
		return nil
	})
}
