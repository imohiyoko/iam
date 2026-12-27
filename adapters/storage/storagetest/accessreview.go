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

// アクセスの棚卸し（ADR 0139）。
func testAccessReviews(t *testing.T, h Harness) {
	s, _ := open(t, h)
	r, other := id.New(id.Realm), id.New(id.Realm)
	o1, o2 := id.New(id.Org), id.New(id.Org)
	mk := func(realm, org string, at time.Time) port.AccessReview {
		return port.AccessReview{ID: id.New(id.AccessReview), PublicID: id.NewExternal(id.AccessReview), RealmID: realm, OrgID: org, Name: "Q1",
			Unreviewed: port.AccessReviewRemove, Status: port.AccessReviewOpen, CreatedByType: "user", CreatedBy: "usr_a", CreatedAt: at, DueAt: at.Add(time.Hour)}
	}
	items := func(rv port.AccessReview, n int) []port.AccessReviewItem {
		until := T0.Add(time.Hour)
		var out []port.AccessReviewItem
		for i := 1; i <= n; i++ {
			x := port.AccessReviewItem{RealmID: rv.RealmID, ReviewID: rv.ID, Seq: i, Kind: port.ReviewRoleBinding, BindingID: fmt.Sprint("rbd_", i), Role: "rol_1",
				RoleName: "Sales", ResourceType: "docs.doc", ResourceID: "d1", PrincipalType: port.PrincipalUser, PrincipalID: "usr_b", GrantedAt: T0,
				Valid: port.Period{Until: &until}, State: port.ReviewPending}
			if i%2 == 0 {
				x = port.AccessReviewItem{RealmID: rv.RealmID, ReviewID: rv.ID, Seq: i, Kind: port.ReviewGroupMember, GroupID: "grp_1", GroupName: "Temps",
					PrincipalType: port.PrincipalServiceAccount, PrincipalID: "sva_1", GrantedAt: T0, State: port.ReviewPending}
			}
			out = append(out, x)
		}
		return out
	}
	create := func(rv port.AccessReview, n int) error {
		return s.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error { return tx.AccessReviews().Create(ctx, rv, items(rv, n)) })
	}
	a, b, c := mk(r, o1, T0), mk(r, o2, T0), mk(other, o1, T0)
	for _, x := range []port.AccessReview{a, b, c} {
		if err := create(x, 3); err != nil {
			t.Fatal(err)
		}
	}
	// 開いている棚卸しは Org に1つ。
	if err := conflict("second open review", create(mk(r, o1, T0.Add(time.Second)), 0)); err != nil {
		t.Fatal(err)
	}
	a2 := mk(r, o1, T0.Add(2*time.Second))
	closed := T0.Add(time.Second)
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessReviews()
		if got, err := repo.Get(ctx, r, o1, a.PublicID); err != nil || !reflect.DeepEqual(got, a) {
			return fmt.Errorf("get = %+v, %v", got, err)
		}
		if got, err := repo.GetByPublicID(ctx, r, a.PublicID); err != nil || !reflect.DeepEqual(got, a) {
			return fmt.Errorf("getByPublicID = %+v, %v", got, err)
		}
		_, err := repo.Get(ctx, r, o2, a.PublicID)
		if err := notFound("get from another org", err); err != nil {
			return err
		}
		_, err = repo.GetByPublicID(ctx, other, a.PublicID)
		if err := notFound("get from another realm", err); err != nil {
			return err
		}
		all := items(a, 3)
		for _, p := range []struct {
			state     port.AccessReviewState
			after, n  int
			want      []port.AccessReviewItem
			fromRealm string
		}{{"", 0, 10, all, r}, {"", 1, 1, all[1:2], r}, {port.ReviewPending, 2, 10, all[2:], r}, {port.ReviewKept, 0, 10, []port.AccessReviewItem{}, r},
			{"", 0, 10, []port.AccessReviewItem{}, other}} {
			if got, err := repo.ListItems(ctx, p.fromRealm, a.ID, p.state, p.after, p.n); err != nil || !reflect.DeepEqual(got, p.want) {
				return fmt.Errorf("items(%q, %d, %d) = %+v, %v", p.state, p.after, p.n, got, err)
			}
		}
		i := all[1]
		i.State, i.DecidedByType, i.DecidedBy, i.DecidedAt, i.Comment = port.ReviewKept, "user", "usr_a", &closed, "ok"
		if err := repo.SetDecision(ctx, i); err != nil {
			return err
		}
		if got, err := repo.GetItem(ctx, r, a.ID, 2); err != nil || !reflect.DeepEqual(got, i) {
			return fmt.Errorf("item = %+v, %v", got, err)
		}
		_, err = repo.GetItem(ctx, r, a.ID, 4)
		if err := notFound("missing item", err); err != nil {
			return err
		}
		i.Seq = 4
		if err := notFound("decide a missing item", repo.SetDecision(ctx, i)); err != nil {
			return err
		}
		if got, err := repo.CountItems(ctx, r, a.ID); err != nil || !reflect.DeepEqual(got, map[port.AccessReviewState]int{port.ReviewPending: 2, port.ReviewKept: 1}) {
			return fmt.Errorf("counts = %v, %v", got, err)
		}
		if err := notFound("close from another realm", repo.Close(ctx, other, a.ID, port.AccessReviewCompleted, closed)); err != nil {
			return err
		}
		if err := repo.Close(ctx, r, a.ID, port.AccessReviewCompleted, closed); err != nil {
			return err
		}
		return notFound("close twice", repo.Close(ctx, r, a.ID, port.AccessReviewCancelled, closed))
	})
	a.Status, a.ClosedAt = port.AccessReviewCompleted, &closed
	if err := create(a2, 1); err != nil {
		t.Fatal(err)
	}
	tx(t, s, func(ctx context.Context, tx port.Tx) error {
		repo := tx.AccessReviews()
		if got, err := repo.List(ctx, r, o1, 10); err != nil || !reflect.DeepEqual(got, []port.AccessReview{a2, a}) {
			return fmt.Errorf("list = %+v, %v", got, err)
		}
		if got, err := repo.List(ctx, r, o1, 1); err != nil || !reflect.DeepEqual(got, []port.AccessReview{a2}) {
			return fmt.Errorf("list(1) = %+v, %v", got, err)
		}
		if n, err := repo.Count(ctx); err != nil || n != 4+10 {
			return fmt.Errorf("count = %d, %v", n, err)
		}
		if err := repo.DeleteByOrg(ctx, r, o1); err != nil {
			return err
		}
		if got, err := repo.List(ctx, r, o1, 10); err != nil || len(got) != 0 {
			return fmt.Errorf("list after delete = %+v, %v", got, err)
		}
		if n, err := repo.Count(ctx); err != nil || n != 2+6 {
			return fmt.Errorf("count after delete = %d, %v", n, err)
		}
		// 項目が先に消え、棚卸しが後に消える。
		for _, want := range []int{5, 3, 0} {
			if n, err := repo.Purge(ctx, 5); err != nil || n != want {
				return fmt.Errorf("purge = %d, %v; want %d", n, err, want)
			}
		}
		return nil
	})
}
