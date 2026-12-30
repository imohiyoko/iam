// Package storetest は entitlements の Storage のポート（entitlements.Store）の契約テスト（ADR 0131、design.md 12章）。
// 各アダプタのテストから Run を呼ぶ。
package storetest

import (
	"context"
	"errors"
	"fmt"
	"reflect"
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
	t.Run("View", func(t *testing.T) { view(t, newStore(t)) })
	t.Run("AssignSeatConcurrent", func(t *testing.T) { assignSeatConcurrent(t, newStore(t)) })
	t.Run("Cursor", func(t *testing.T) { cursor(t, newStore(t)) })
	t.Run("BenefitRules", func(t *testing.T) { benefitRules(t, newStore(t)) })
	t.Run("EntitlementsBySource", func(t *testing.T) { entitlementsBySource(t, newStore(t)) })
	t.Run("DueEntitlements", func(t *testing.T) { dueEntitlements(t, newStore(t)) })
	t.Run("OpenSeats", func(t *testing.T) { openSeats(t, newStore(t)) })
	t.Run("Notices", func(t *testing.T) { notices(t, newStore(t)) })
}

func tx(t *testing.T, s entitlements.Store, fn func(context.Context, entitlements.Tx) error) {
	t.Helper()
	if err := s.Tx(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func ptr(t time.Time) *time.Time { return &t }

// View は確定した内容を読み、書き込みは失敗して何も残らない（ADR 0166）。
func view(t *testing.T, s entitlements.Store) {
	ctx := context.Background()
	tx(t, s, func(ctx context.Context, x entitlements.Tx) error { return x.PutCursor(ctx, "c", 3) })
	if err := s.View(ctx, func(ctx context.Context, x entitlements.Tx) error { return x.PutCursor(ctx, "c", 9) }); err == nil {
		t.Error("a write in View succeeded")
	}
	if err := s.View(ctx, func(ctx context.Context, x entitlements.Tx) error {
		if n, err := x.GetCursor(ctx, "c"); err != nil || n != 3 {
			t.Errorf("cursor = %d, %v; want 3", n, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func planRoundTrip(t *testing.T, s entitlements.Store) {
	p := entitlements.Plan{ID: "pln_1", RealmID: "rlm_1", Service: "docs", Name: "Team", Features: []string{"docs.a", "docs.b"},
		Limits: map[string]int64{"docs.projects": 10}, OrgKinds: []entitlements.OrgKind{entitlements.OrgPersonal, entitlements.OrgShared},
		SeatMode: entitlements.SeatsAssigned, MachineAccess: entitlements.MachineAssigned, MachineFeatures: []string{"docs.b"},
		MachineIncluded: new(0)}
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
			len(got.Limits) != 1 || !slices.Equal(got.OrgKinds, p.OrgKinds) || got.SeatMode != p.SeatMode ||
			got.MachineAccess != p.MachineAccess || !slices.Equal(got.MachineFeatures, p.MachineFeatures) ||
			got.MachineIncluded == nil || *got.MachineIncluded != 0 {
			return fmt.Errorf("plan = %+v", got)
		}
		got, err = tx.GetPlan(ctx, "rlm_1", "pln_2")
		if err != nil {
			return err
		}
		if len(got.Features) != 0 || len(got.Limits) != 0 || got.Machine() != entitlements.MachineNone || len(got.MachineFeatures) != 0 ||
			got.MachineIncluded != nil {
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
	e1 := entitlements.Entitlement{ID: "ent_1", RealmID: "rlm_1", OrgID: "org_1", PlanID: "pln_1", Seats: 3, MachineSeats: 2, Source: entitlements.SourceBenefit,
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
		e1.Status, e1.SuspendReason, e1.Seats, e1.EndsAt, e1.SuspendedAt = entitlements.StatusSuspended, entitlements.SuspendUnpaid, 5, nil, ptr(T0.Add(time.Minute))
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
	return a.ID == b.ID && a.RealmID == b.RealmID && a.OrgID == b.OrgID && a.PlanID == b.PlanID && a.Seats == b.Seats && a.MachineSeats == b.MachineSeats &&
		a.Source == b.Source && a.SourceRef == b.SourceRef && a.PayerOrgID == b.PayerOrgID && a.StartsAt.Equal(b.StartsAt) &&
		sameTime(a.EndsAt, b.EndsAt) && a.Status == b.Status && a.SuspendReason == b.SuspendReason &&
		sameTime(a.SuspendedAt, b.SuspendedAt) && a.CreatedAt.Equal(b.CreatedAt)
}

func seatRoundTrip(t *testing.T, s entitlements.Store) {
	a1 := entitlements.SeatAssignment{ID: "sea_1", RealmID: "rlm_1", EntitlementID: "ent_1", UserID: "usr_1", StartsAt: T0.Add(time.Minute)}
	a2 := entitlements.SeatAssignment{ID: "sea_2", RealmID: "rlm_1", EntitlementID: "ent_1", UserID: "usr_2", StartsAt: T0}
	a3 := entitlements.SeatAssignment{ID: "sea_3", RealmID: "rlm_1", EntitlementID: "ent_2", HolderType: entitlements.HolderServiceAccount,
		UserID: "sva_1", StartsAt: T0}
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
		if got.UserID != "usr_1" || got.Holder() != entitlements.HolderUser || !got.StartsAt.Equal(a1.StartsAt) || !sameTime(got.EndsAt, a1.EndsAt) ||
			got.EndReason != a1.EndReason {
			return fmt.Errorf("seat = %+v", got)
		}
		if got, err := tx.GetSeat(ctx, "rlm_1", "sea_3"); err != nil || got.HolderType != entitlements.HolderServiceAccount || got.UserID != "sva_1" {
			return fmt.Errorf("service account seat = %+v, %v", got, err)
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
			_, err := svc.AssignSeat(ctx, "rlm_1", e.ID, entitlements.HolderUser, fmt.Sprintf("usr_%d", i))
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

func benefitRules(t *testing.T, s entitlements.Store) {
	r1 := entitlements.BenefitRule{ID: "bnr_1", RealmID: "rlm_1", OrgID: "org_a", PlanID: "pln_1", Grace: 72 * time.Hour, CreatedAt: T0.Add(time.Second)}
	r2 := entitlements.BenefitRule{ID: "bnr_2", RealmID: "rlm_1", OrgID: "org_a", PlanID: "pln_2", CreatedAt: T0}
	r3 := entitlements.BenefitRule{ID: "bnr_0", RealmID: "rlm_2", OrgID: "org_b", PlanID: "pln_1", CreatedAt: T0}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, r := range []entitlements.BenefitRule{r1, r2, r3} {
			if err := tx.CreateBenefitRule(ctx, r); err != nil {
				return err
			}
		}
		if err := tx.CreateBenefitRule(ctx, r1); !errors.Is(err, errs.Conflict) {
			return fmt.Errorf("duplicate: err = %v", err)
		}
		return nil
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		got, err := tx.GetBenefitRule(ctx, "rlm_1", "bnr_1")
		if err != nil || got.Grace != r1.Grace || got.PlanID != "pln_1" || !got.CreatedAt.Equal(r1.CreatedAt) || got.EndedAt != nil {
			return fmt.Errorf("rule = %+v %v", got, err)
		}
		list, err := tx.ListBenefitRulesByOrg(ctx, "rlm_1", "org_a")
		if err != nil || len(list) != 2 || list[0].ID != "bnr_2" || list[1].ID != "bnr_1" {
			return fmt.Errorf("by org = %+v %v", list, err)
		}
		r2.EndedAt, r2.Grace = ptr(T0.Add(time.Hour)), time.Hour
		if err := tx.UpdateBenefitRule(ctx, r2); err != nil {
			return err
		}
		missing := r2
		missing.ID = "bnr_x"
		if err := tx.UpdateBenefitRule(ctx, missing); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("update missing: %v", err)
		}
		if _, err := tx.GetBenefitRule(ctx, "rlm_2", "bnr_1"); !errors.Is(err, errs.NotFound) {
			return fmt.Errorf("other realm: %v", err)
		}
		return nil
	})
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		got, err := tx.GetBenefitRule(ctx, "rlm_1", "bnr_2")
		if err != nil || got.EndedAt == nil || !got.EndedAt.Equal(T0.Add(time.Hour)) || got.Grace != time.Hour {
			return fmt.Errorf("updated = %+v %v", got, err)
		}
		// 終えていない規則を realm と ID の順にページで返す。
		page, err := tx.ListActiveBenefitRules(ctx, "", "", 1)
		if err != nil || len(page) != 1 || page[0].ID != "bnr_1" {
			return fmt.Errorf("page 1 = %+v %v", page, err)
		}
		page, err = tx.ListActiveBenefitRules(ctx, page[0].RealmID, page[0].ID, 10)
		if err != nil || len(page) != 1 || page[0].ID != "bnr_0" || page[0].RealmID != "rlm_2" {
			return fmt.Errorf("page 2 = %+v %v", page, err)
		}
		return nil
	})
}

func entitlementsBySource(t *testing.T, s entitlements.Store) {
	mk := func(id, ref string, src entitlements.Source, at time.Duration) entitlements.Entitlement {
		return entitlements.Entitlement{ID: id, RealmID: "rlm_1", OrgID: "org_" + id, PlanID: "pln_1", Source: src, SourceRef: ref,
			PayerOrgID: "org_a", StartsAt: T0, Status: entitlements.StatusActive, CreatedAt: T0.Add(at)}
	}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, e := range []entitlements.Entitlement{mk("e2", "bnr_1", entitlements.SourceBenefit, 2), mk("e1", "bnr_1", entitlements.SourceBenefit, 1),
			mk("e3", "bnr_2", entitlements.SourceBenefit, 0), mk("e4", "bnr_1", entitlements.SourceManual, 0)} {
			if err := tx.CreateEntitlement(ctx, e); err != nil {
				return err
			}
		}
		list, err := tx.ListEntitlementsBySource(ctx, "rlm_1", entitlements.SourceBenefit, "bnr_1")
		if err != nil || len(list) != 2 || list[0].ID != "e1" || list[1].ID != "e2" {
			return fmt.Errorf("by source = %+v %v", list, err)
		}
		return nil
	})
}

func dueEntitlements(t *testing.T, s entitlements.Store) {
	mk := func(realm, id string, st entitlements.Status, ends *time.Time) entitlements.Entitlement {
		return entitlements.Entitlement{ID: id, RealmID: realm, OrgID: "org_1", PlanID: "pln_1", Source: entitlements.SourceManual,
			PayerOrgID: "org_1", StartsAt: T0, EndsAt: ends, Status: st, CreatedAt: T0}
	}
	now := T0.Add(time.Hour)
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, e := range []entitlements.Entitlement{
			mk("rlm_1", "e_active", entitlements.StatusActive, nil),
			mk("rlm_1", "e_future", entitlements.StatusActive, ptr(now.Add(time.Second))),
			mk("rlm_1", "e_due", entitlements.StatusActive, ptr(now)),
			mk("rlm_1", "e_ended", entitlements.StatusEnded, ptr(T0)),
			mk("rlm_1", "e_susp", entitlements.StatusSuspended, nil),
			mk("rlm_2", "e_a", entitlements.StatusSuspended, nil),
		} {
			if err := tx.CreateEntitlement(ctx, e); err != nil {
				return err
			}
		}
		page, err := tx.ListDueEntitlements(ctx, now, "", "", 2)
		if err != nil || len(page) != 2 || page[0].ID != "e_due" || page[1].ID != "e_susp" {
			return fmt.Errorf("page 1 = %+v %v", page, err)
		}
		page, err = tx.ListDueEntitlements(ctx, now, page[1].RealmID, page[1].ID, 10)
		if err != nil || len(page) != 1 || page[0].ID != "e_a" {
			return fmt.Errorf("page 2 = %+v %v", page, err)
		}
		return nil
	})
}

func openSeats(t *testing.T, s entitlements.Store) {
	mk := func(realm, id string, ends *time.Time) entitlements.SeatAssignment {
		return entitlements.SeatAssignment{ID: id, RealmID: realm, EntitlementID: "ent_1", UserID: "usr_1", StartsAt: T0, EndsAt: ends}
	}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, a := range []entitlements.SeatAssignment{
			mk("rlm_1", "sea_a", nil),
			mk("rlm_1", "sea_b", ptr(T0)),
			mk("rlm_1", "sea_c", nil),
			mk("rlm_2", "sea_a", nil),
		} {
			if a.EndsAt != nil {
				a.EndReason = entitlements.SeatReleasedByAdmin
			}
			if err := tx.CreateSeat(ctx, a); err != nil {
				return err
			}
		}
		page, err := tx.ListOpenSeats(ctx, "", "", 2)
		if err != nil || len(page) != 2 || page[0].ID != "sea_a" || page[1].ID != "sea_c" || page[1].RealmID != "rlm_1" {
			return fmt.Errorf("page 1 = %+v %v", page, err)
		}
		page, err = tx.ListOpenSeats(ctx, page[1].RealmID, page[1].ID, 10)
		if err != nil || len(page) != 1 || page[0].RealmID != "rlm_2" || page[0].ID != "sea_a" {
			return fmt.Errorf("page 2 = %+v %v", page, err)
		}
		return nil
	})
}

func notices(t *testing.T, s entitlements.Store) {
	mk := func(realm, id string, at time.Time) entitlements.Notice {
		return entitlements.Notice{ID: id, RealmID: realm, Kind: entitlements.NoticeSeatReleased, RefID: "sea_" + id, Reason: "membership_ended", CreatedAt: at}
	}
	tx(t, s, func(ctx context.Context, tx entitlements.Tx) error {
		for _, n := range []entitlements.Notice{
			mk("rlm_2", "ntc_b", T0),
			mk("rlm_1", "ntc_c", T0.Add(time.Second)),
			mk("rlm_1", "ntc_a", T0),
		} {
			if err := tx.CreateNotice(ctx, n); err != nil {
				return err
			}
		}
		if err := tx.CreateNotice(ctx, mk("rlm_1", "ntc_a", T0)); !errors.Is(err, errs.Conflict) {
			return fmt.Errorf("duplicate notice: %v", err)
		}
		got, err := tx.ListNotices(ctx, 2)
		if err != nil || len(got) != 2 || got[0].ID != "ntc_a" || got[1].ID != "ntc_b" {
			return fmt.Errorf("page = %+v %v", got, err)
		}
		if want := mk("rlm_1", "ntc_a", T0); !reflect.DeepEqual(got[0], want) {
			return fmt.Errorf("round trip = %+v, want %+v", got[0], want)
		}
		if err := tx.DeleteNotice(ctx, "rlm_1", "ntc_a"); err != nil {
			return err
		}
		if err := tx.DeleteNotice(ctx, "rlm_1", "ntc_a"); err != nil {
			return fmt.Errorf("delete missing: %v", err)
		}
		got, err = tx.ListNotices(ctx, 10)
		if err != nil || len(got) != 2 || got[0].ID != "ntc_b" || got[1].ID != "ntc_c" {
			return fmt.Errorf("after delete = %+v %v", got, err)
		}
		return nil
	})
}
