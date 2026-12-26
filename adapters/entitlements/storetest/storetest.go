// Package storetest は entitlements の Storage のポート（entitlements.Store）の契約テスト（ADR 0131、design.md 12章）。
// 各アダプタのテストから Run を呼ぶ。
package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
)

// T0 は契約テストの時刻。
var T0 = time.Date(2026, 12, 1, 9, 0, 0, 123456789, time.UTC)

// Run は、newStore が返す空の Store について契約を確かめる。
func Run(t *testing.T, newStore func(t *testing.T) entitlements.Store) {
	t.Run("PlanRoundTrip", func(t *testing.T) { planRoundTrip(t, newStore(t)) })
	t.Run("OrgRoundTrip", func(t *testing.T) { orgRoundTrip(t, newStore(t)) })
	t.Run("EntitlementRoundTrip", func(t *testing.T) { entitlementRoundTrip(t, newStore(t)) })
	t.Run("SeatRoundTrip", func(t *testing.T) { seatRoundTrip(t, newStore(t)) })
	t.Run("RealmIsolation", func(t *testing.T) { realmIsolation(t, newStore(t)) })
	t.Run("Rollback", func(t *testing.T) { rollback(t, newStore(t)) })
	t.Run("AssignSeatConcurrent", func(t *testing.T) { assignSeatConcurrent(t, newStore(t)) })
	t.Run("Cursor", func(t *testing.T) { cursor(t, newStore(t)) })
}

func tx(t *testing.T, s entitlements.Store, fn func(context.Context, entitlements.Tx) error) {
	t.Helper()
	if err := s.Tx(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func ptr(t time.Time) *time.Time { return &t }

func planRoundTrip(t *testing.T, s entitlements.Store) {
	p := entitlements.Plan{ID: "pln_1", RealmID: "rlm_1", Service: "docs", Name: "Team", Features: []string{"docs.a", "docs.b"},
		Limits: map[string]int64{"docs.projects": 10}, OrgKinds: []entitlements.OrgKind{entitlements.OrgPersonal, entitlements.OrgShared},
		SeatMode: entitlements.SeatsAssigned}
	empty := entitlements.Plan{ID: "pln_2", RealmID: "rlm_1", Service: "docs", Name: "Empty", OrgKinds: []entitlements.OrgKind{entitlements.OrgShared},
		SeatMode: entitlements.SeatsAllMembers}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		if err := tx.PutPlan(ctx, p); err != nil {
			return err
		}
		return tx.PutPlan(ctx, empty)
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		got, err := tx.GetPlan(ctx, "rlm_1", "pln_1")
		if err != nil {
			return err
		}
		if got.Service != p.Service || got.Name != p.Name || !slices.Equal(got.Features, p.Features) || got.Limits["docs.projects"] != 10 ||
			len(got.Limits) != 1 || !slices.Equal(got.OrgKinds, p.OrgKinds) || got.SeatMode != p.SeatMode {
			return fmt.Errorf("plan = %+v", got)
		}
		got, err = tx.GetPlan(ctx, "rlm_1", "pln_2")
		if err != nil {
			return err
		}
		if len(got.Features) != 0 || len(got.Limits) != 0 {
			return fmt.Errorf("empty plan = %+v", got)
		}
		if _, err := tx.GetPlan(ctx, "rlm_1", "pln_x"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("missing plan: err = %v", err)
		}
		return nil
	})
}

func orgRoundTrip(t *testing.T, s entitlements.Store) {
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		return tx.PutOrg(ctx, entitlements.Org{ID: "org_1", RealmID: "rlm_1", Kind: entitlements.OrgPersonal})
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		got, err := tx.GetOrg(ctx, "rlm_1", "org_1")
		if err != nil {
			return err
		}
		if got.Kind != entitlements.OrgPersonal {
			return fmt.Errorf("org = %+v", got)
		}
		if _, err := tx.GetOrg(ctx, "rlm_1", "org_x"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("missing org: err = %v", err)
		}
		return nil
	})
}

func entitlementRoundTrip(t *testing.T, s entitlements.Store) {
	e1 := entitlements.Entitlement{ID: "ent_1", RealmID: "rlm_1", OrgID: "org_1", PlanID: "pln_1", Seats: 3, Source: entitlements.SourceBenefit,
		SourceRef: "ref", PayerOrgID: "org_2", StartsAt: T0, EndsAt: ptr(T0.Add(time.Hour)), Status: entitlements.StatusActive, CreatedAt: T0.Add(time.Second)}
	e2 := entitlements.Entitlement{ID: "ent_2", RealmID: "rlm_1", OrgID: "org_1", PlanID: "pln_1", Source: entitlements.SourceSubscription,
		PayerOrgID: "org_1", StartsAt: T0, Status: entitlements.StatusActive, CreatedAt: T0}
	other := entitlements.Entitlement{ID: "ent_3", RealmID: "rlm_1", OrgID: "org_9", PlanID: "pln_1", Source: entitlements.SourceManual,
		PayerOrgID: "org_9", StartsAt: T0, Status: entitlements.StatusActive, CreatedAt: T0}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, e := range []entitlements.Entitlement{e1, e2, other} {
			if err := tx.CreateEntitlement(ctx, e); err != nil {
				return err
			}
		}
		if err := tx.CreateEntitlement(ctx, e1); !errors.Is(err, errs.Conflict) {
			return fmt.Errorf("duplicate: err = %v", err)
		}
		return nil
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		got, err := tx.GetEntitlement(ctx, "rlm_1", "ent_1")
		if err != nil {
			return err
		}
		if !sameEntitlement(got, e1) {
			return fmt.Errorf("entitlement = %+v", got)
		}
		list, err := tx.ListEntitlementsByOrg(ctx, "rlm_1", "org_1")
		if err != nil {
			return err
		}
		if len(list) != 2 || list[0].ID != "ent_2" || list[1].ID != "ent_1" {
			return fmt.Errorf("list = %+v", list)
		}
		e1.Status, e1.SuspendReason, e1.Seats, e1.EndsAt = entitlements.StatusSuspended, entitlements.SuspendUnpaid, 5, nil
		if err := tx.UpdateEntitlement(ctx, e1); err != nil {
			return err
		}
		got, err = tx.GetEntitlement(ctx, "rlm_1", "ent_1")
		if err != nil {
			return err
		}
		if !sameEntitlement(got, e1) {
			return fmt.Errorf("updated = %+v", got)
		}
		missing := e1
		missing.ID = "ent_x"
		if err := tx.UpdateEntitlement(ctx, missing); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("update missing: err = %v", err)
		}
		if _, err := tx.GetEntitlement(ctx, "rlm_1", "ent_x"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("missing: err = %v", err)
		}
		return nil
	})
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func sameEntitlement(a, b entitlements.Entitlement) bool {
	return a.ID == b.ID && a.RealmID == b.RealmID && a.OrgID == b.OrgID && a.PlanID == b.PlanID && a.Seats == b.Seats &&
		a.Source == b.Source && a.SourceRef == b.SourceRef && a.PayerOrgID == b.PayerOrgID && a.StartsAt.Equal(b.StartsAt) &&
		sameTime(a.EndsAt, b.EndsAt) && a.Status == b.Status && a.SuspendReason == b.SuspendReason && a.CreatedAt.Equal(b.CreatedAt)
}

func seatRoundTrip(t *testing.T, s entitlements.Store) {
	a1 := entitlements.SeatAssignment{ID: "sea_1", RealmID: "rlm_1", EntitlementID: "ent_1", UserID: "usr_1", StartsAt: T0.Add(time.Minute)}
	a2 := entitlements.SeatAssignment{ID: "sea_2", RealmID: "rlm_1", EntitlementID: "ent_1", UserID: "usr_2", StartsAt: T0}
	a3 := entitlements.SeatAssignment{ID: "sea_3", RealmID: "rlm_1", EntitlementID: "ent_2", UserID: "usr_1", StartsAt: T0}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, a := range []entitlements.SeatAssignment{a1, a2, a3} {
			if err := tx.CreateSeat(ctx, a); err != nil {
				return err
			}
		}
		if err := tx.CreateSeat(ctx, a1); !errors.Is(err, errs.Conflict) {
			return fmt.Errorf("duplicate: err = %v", err)
		}
		return nil
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		list, err := tx.ListSeatsByEntitlement(ctx, "rlm_1", "ent_1")
		if err != nil {
			return err
		}
		if len(list) != 2 || list[0].ID != "sea_2" || list[1].ID != "sea_1" {
			return fmt.Errorf("list = %+v", list)
		}
		a1.EndsAt, a1.EndReason = ptr(T0.Add(time.Hour)), entitlements.SeatReleasedByAdmin
		if err := tx.UpdateSeat(ctx, a1); err != nil {
			return err
		}
		got, err := tx.GetSeat(ctx, "rlm_1", "sea_1")
		if err != nil {
			return err
		}
		if got.UserID != "usr_1" || !got.StartsAt.Equal(a1.StartsAt) || !sameTime(got.EndsAt, a1.EndsAt) || got.EndReason != a1.EndReason {
			return fmt.Errorf("seat = %+v", got)
		}
		missing := a1
		missing.ID = "sea_x"
		if err := tx.UpdateSeat(ctx, missing); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("update missing: err = %v", err)
		}
		if _, err := tx.GetSeat(ctx, "rlm_1", "sea_x"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("missing: err = %v", err)
		}
		return nil
	})
}

func realmIsolation(t *testing.T, s entitlements.Store) {
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		if err := tx.PutOrg(ctx, entitlements.Org{ID: "org_1", RealmID: "rlm_1", Kind: entitlements.OrgShared}); err != nil {
			return err
		}
		return tx.CreateEntitlement(ctx, entitlements.Entitlement{ID: "ent_1", RealmID: "rlm_1", OrgID: "org_1", PlanID: "pln_1",
			Source: entitlements.SourceManual, PayerOrgID: "org_1", StartsAt: T0, Status: entitlements.StatusActive, CreatedAt: T0})
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		if _, err := tx.GetOrg(ctx, "rlm_2", "org_1"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("org across realms: err = %v", err)
		}
		if _, err := tx.GetEntitlement(ctx, "rlm_2", "ent_1"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("entitlement across realms: err = %v", err)
		}
		list, err := tx.ListEntitlementsByOrg(ctx, "rlm_2", "org_1")
		if err != nil || len(list) != 0 {
			return fmt.Errorf("list across realms = %v, %v", list, err)
		}
		return nil
	})
}

func rollback(t *testing.T, s entitlements.Store) {
	boom := errors.New("boom")
	err := s.Tx(context.Background(), func(ctx context.Context, tx entitlements.Tx) error {
		if err := tx.PutOrg(ctx, entitlements.Org{ID: "org_1", RealmID: "rlm_1", Kind: entitlements.OrgShared}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		if _, err := tx.GetOrg(ctx, "rlm_1", "org_1"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("rolled back org: err = %v", err)
		}
		return nil
	})
}

// シートの数の確認と割り当ては、同時に呼んでも上限を超えない（トランザクションが直列であること）。
func assignSeatConcurrent(t *testing.T, s entitlements.Store) {
	ctx := context.Background()
	svc := &entitlements.Service{Store: s, Clock: clock.NewFake(T0)}
	if err := svc.SyncOrg(ctx, entitlements.Org{ID: "org_1", RealmID: "rlm_1", Kind: entitlements.OrgShared}); err != nil {
		t.Fatal(err)
	}
	p, err := svc.RegisterPlan(ctx, entitlements.Plan{RealmID: "rlm_1", Service: "crm", Name: "Seats", Features: []string{"crm.use"},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAssigned})
	if err != nil {
		t.Fatal(err)
	}
	e, err := svc.Grant(ctx, entitlements.Entitlement{RealmID: "rlm_1", OrgID: "org_1", PlanID: p.ID, Seats: 3, Source: entitlements.SourceSubscription})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := svc.AssignSeat(ctx, "rlm_1", e.ID, fmt.Sprintf("usr_%d", i))
			if err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
				return
			}
			var ee *errs.Error
			if !errors.As(err, &ee) || (ee.Code != entitlements.CodeSeatsExhausted && ee.Kind != errs.KindUnavailable) {
				t.Errorf("assign: %v", err)
			}
		}()
	}
	wg.Wait()
	if ok != 3 {
		t.Fatalf("assigned %d seats, want 3", ok)
	}
}

func cursor(t *testing.T, s entitlements.Store) {
	tx(t, s, func(ctx context.Context, x entitlements.Tx) error {
		if _, err := x.GetCursor(ctx, "iam_events"); !errors.Is(err, errs.NotFound) {
			t.Fatalf("missing cursor: %v", err)
		}
		if err := x.PutCursor(ctx, "iam_events", 41); err != nil {
			return err
		}
		return x.PutCursor(ctx, "iam_events", 42)
	})
	tx(t, s, func(ctx context.Context, x entitlements.Tx) error {
		if seq, err := x.GetCursor(ctx, "iam_events"); err != nil || seq != 42 {
			t.Fatalf("cursor: %d %v", seq, err)
		}
		if _, err := x.GetCursor(ctx, "other"); !errors.Is(err, errs.NotFound) {
			t.Fatalf("other cursor: %v", err)
		}
		return nil
	})
}
