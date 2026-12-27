package storagetest

import (
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 連携先ごとに使える会社・Group・人の絞り込み（ADR 0149）の契約。

func testAppAccess(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, other := id.New(id.Realm), id.New(id.Realm)
	org, grp := port.AppSubject{Type: port.AppSubjectOrg, ID: "o1"}, port.AppSubject{Type: port.AppSubjectGroup, ID: "g1"}
	u1, u2 := port.AppSubject{Type: port.AppSubjectUser, ID: "u1"}, port.AppSubject{Type: port.AppSubjectUser, ID: "u2"}
	client, sp, sp2 := port.AppRef{Kind: port.AppClient, ID: "a"}, port.AppRef{Kind: port.AppSAMLSP, ID: "a"}, port.AppRef{Kind: port.AppSAMLSP, ID: "b"}
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		w := tx.AppAccess()
		want := func(realm string, app port.AppRef, created, updated time.Time, ss ...port.AppSubject) error {
			got, err := w.Get(ctx, realm, app)
			exp := port.AppAccess{RealmID: realm, App: app, Subjects: append([]port.AppSubject{}, ss...), CreatedAt: created, UpdatedAt: updated}
			if err != nil || !reflect.DeepEqual(got, exp) {
				return fmt.Errorf("get %v = %+v, %v; want %+v", app, got, err, exp)
			}
			return nil
		}
		if err := notFound("get missing", second(w.Get(ctx, r, client))); err != nil {
			return err
		}
		for _, a := range []port.AppAccess{
			{RealmID: r, App: client, Subjects: []port.AppSubject{u2, org, u1, grp, u1}, CreatedAt: T0, UpdatedAt: T0},
			{RealmID: r, App: sp, CreatedAt: T0, UpdatedAt: T0}, // 相手なし（だれも使えない）
			{RealmID: r, App: sp2, Subjects: []port.AppSubject{u1}, CreatedAt: T0, UpdatedAt: T0},
			{RealmID: other, App: client, Subjects: []port.AppSubject{u1}, CreatedAt: T0, UpdatedAt: T0},
		} {
			if err := w.Put(ctx, a); err != nil {
				return fmt.Errorf("put: %w", err)
			}
		}
		// 種類・ID の順で、重複は1つ。
		if err := want(r, client, T0, T0, grp, org, u1, u2); err != nil {
			return err
		}
		// 種類が違えば別の連携先。相手が無い絞り込みも残る。
		if err := want(r, sp, T0, T0); err != nil {
			return err
		}
		// 置き換え。作成時刻は変えない。
		later := T0.Add(time.Hour)
		if err := w.Put(ctx, port.AppAccess{RealmID: r, App: client, Subjects: []port.AppSubject{org, u1, u2}, CreatedAt: later, UpdatedAt: later}); err != nil {
			return err
		}
		if err := want(r, client, T0, later, org, u1, u2); err != nil {
			return err
		}
		// 付け替え：既にある相手とは1つにする。ほかの realm には触らない。
		if n, err := w.MoveSubject(ctx, r, u1, u2); err != nil || n != 2 {
			return fmt.Errorf("move = %d, %v", n, err)
		}
		if err := want(r, client, T0, later, org, u2); err != nil {
			return err
		}
		if err := want(r, sp2, T0, T0, u2); err != nil {
			return err
		}
		if err := want(other, client, T0, T0, u1); err != nil {
			return err
		}
		// 同じ相手への付け替えは何もしない。
		if n, err := w.MoveSubject(ctx, r, u2, u2); err != nil || n != 0 {
			return fmt.Errorf("move to itself = %d, %v", n, err)
		}
		// 相手を外しても、絞り込みは残る。
		if n, err := w.DeleteSubject(ctx, r, u2); err != nil || n != 2 {
			return fmt.Errorf("delete subject = %d, %v", n, err)
		}
		if err := want(r, sp2, T0, T0); err != nil {
			return err
		}
		if err := want(r, client, T0, later, org); err != nil {
			return err
		}
		if err := w.Delete(ctx, r, client); err != nil {
			return err
		}
		if err := notFound("delete twice", w.Delete(ctx, r, client)); err != nil {
			return err
		}
		if err := notFound("get deleted", second(w.Get(ctx, r, client))); err != nil {
			return err
		}
		if n, err := w.Count(ctx, port.AppSAMLSP); err != nil || n != 2 {
			return fmt.Errorf("count = %d, %v", n, err)
		}
		if n, err := w.Purge(ctx, port.AppSAMLSP, 1); err != nil || n != 1 {
			return fmt.Errorf("purge = %d, %v", n, err)
		}
		if n, err := w.Purge(ctx, port.AppSAMLSP, 10); err != nil || n != 1 {
			return fmt.Errorf("purge rest = %d, %v", n, err)
		}
		// ほかの種類は残る。
		return want(other, client, T0, T0, u1)
	})
}
