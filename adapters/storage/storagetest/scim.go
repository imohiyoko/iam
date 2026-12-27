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

// SCIM が扱うユーザーと Group（ADR 0137）の契約：Org ごとに分かれること、externalId の一意、ページング。

func testSCIMResources(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, other := id.New(id.Realm), id.New(id.Realm)
	o1, o2 := id.New(id.Org), id.New(id.Org)
	mk := func(realm, org string, kind port.SCIMKind, ext string, at time.Time) port.SCIMResource {
		p := id.User
		if kind == port.SCIMGroup {
			p = id.Group
		}
		return port.SCIMResource{RealmID: realm, OrgID: org, Kind: kind, ResourceID: id.New(p), ExternalID: ext, CreatedAt: at, UpdatedAt: at}
	}
	a, b, c := mk(r, o1, port.SCIMUser, "e1", T0), mk(r, o1, port.SCIMUser, "", T0.Add(time.Second)), mk(r, o1, port.SCIMUser, "", T0.Add(2*time.Second))
	// 同じ externalId でも、Org・種類・realm が違えば別のもの。
	rest := []port.SCIMResource{mk(r, o2, port.SCIMUser, "e1", T0), mk(r, o1, port.SCIMGroup, "e1", T0), mk(other, o1, port.SCIMUser, "e1", T0)}
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.SCIMResources()
		for _, x := range append([]port.SCIMResource{c, a, b}, rest...) {
			if err := repo.Create(ctx, x); err != nil {
				return fmt.Errorf("create %+v: %w", x, err)
			}
		}
		if got, err := repo.Get(ctx, r, o1, port.SCIMUser, a.ResourceID); err != nil || !reflect.DeepEqual(got, a) {
			return fmt.Errorf("get = %+v, %v", got, err)
		}
		if got, err := repo.GetByExternalID(ctx, r, o1, port.SCIMUser, "e1"); err != nil || !reflect.DeepEqual(got, a) {
			return fmt.Errorf("getByExternalID = %+v, %v", got, err)
		}
		_, err := repo.Get(ctx, r, o2, port.SCIMUser, a.ResourceID)
		if err := notFound("get from another org", err); err != nil {
			return err
		}
		_, err = repo.GetByExternalID(ctx, r, o1, port.SCIMUser, "")
		if err := notFound("empty external id", err); err != nil {
			return err
		}
		for _, p := range []struct {
			off, lim int
			want     []port.SCIMResource
		}{{0, 10, []port.SCIMResource{a, b, c}}, {1, 1, []port.SCIMResource{b}}, {3, 10, []port.SCIMResource{}}, {0, 0, []port.SCIMResource{}}} {
			got, err := repo.List(ctx, r, o1, port.SCIMUser, p.off, p.lim)
			if err != nil || !reflect.DeepEqual(got, p.want) {
				return fmt.Errorf("list %d,%d = %+v, %v", p.off, p.lim, got, err)
			}
		}
		if n, err := repo.Count(ctx, r, o1, port.SCIMUser); err != nil || n != 3 {
			return fmt.Errorf("count = %d, %v", n, err)
		}
		at := T0.Add(time.Hour)
		if err := repo.SetExternalID(ctx, r, o1, port.SCIMUser, b.ResourceID, "e2", at); err != nil {
			return err
		}
		if got, err := repo.GetByExternalID(ctx, r, o1, port.SCIMUser, "e2"); err != nil || got.ResourceID != b.ResourceID || !got.UpdatedAt.Equal(at) {
			return fmt.Errorf("after set = %+v, %v", got, err)
		}
		if err := repo.SetExternalID(ctx, r, o1, port.SCIMUser, b.ResourceID, "", at); err != nil {
			return err
		}
		if err := notFound("set in another org", repo.SetExternalID(ctx, r, o2, port.SCIMUser, a.ResourceID, "x", at)); err != nil {
			return err
		}
		if err := notFound("delete from another org", repo.Delete(ctx, r, o2, port.SCIMUser, a.ResourceID)); err != nil {
			return err
		}
		if err := repo.Delete(ctx, r, o1, port.SCIMUser, c.ResourceID); err != nil {
			return err
		}
		if err := notFound("delete twice", repo.Delete(ctx, r, o1, port.SCIMUser, c.ResourceID)); err != nil {
			return err
		}
		if err := conflict("same resource", repo.Create(ctx, b)); err != nil {
			return err
		}
		if err := conflict("same external id", repo.Create(ctx, mk(r, o1, port.SCIMUser, "e1", T0))); err != nil {
			return err
		}
		if err := conflict("set to a used external id", repo.SetExternalID(ctx, r, o1, port.SCIMUser, b.ResourceID, "e1", at)); err != nil {
			return err
		}
		if n, err := repo.CountAll(ctx); err != nil || n != 5 {
			return fmt.Errorf("countAll = %d, %v", n, err)
		}
		if n, err := repo.Purge(ctx, 2); err != nil || n != 2 {
			return fmt.Errorf("purge = %d, %v", n, err)
		}
		if n, err := repo.Purge(ctx, 10); err != nil || n != 3 {
			return fmt.Errorf("purge = %d, %v", n, err)
		}
		return nil
	})
}
