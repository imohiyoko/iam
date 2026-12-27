package entitlements_test

import (
	"testing"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/internal/testkit"
)

const day = 24 * time.Hour

// 日数は「連携先の値 → 全体の値 → 既定値」の順に引く。
func TestSettingsFor(t *testing.T) {
	var zero entitlements.Settings
	if got := zero.For("docs"); got != entitlements.DefaultTiming {
		t.Fatalf("default: %+v", got)
	}
	s := entitlements.Settings{Default: entitlements.Timing{UnpaidSuspension: 10 * day},
		Services: map[string]entitlements.Timing{"docs": {DataRetention: 90 * day}}}
	if got := s.For("docs"); got.UnpaidSuspension != 10*day || got.DataRetention != 90*day || got.StaleIfError != 24*time.Hour {
		t.Fatalf("docs: %+v", got)
	}
	if got := s.For("crm"); got.UnpaidSuspension != 10*day || got.DataRetention != 30*day {
		t.Fatalf("crm: %+v", got)
	}
}

// 未払いの一時停止は、連携先の日数だけ続いたら終わる。解除すれば数え直す。データの保持の期限は終わりから数える。
func TestUnpaidSuspensionEnds(t *testing.T) {
	f := setup(t)
	f.svc.Settings = entitlements.Settings{Services: map[string]entitlements.Timing{"crm": {UnpaidSuspension: 14 * day}}}
	docs, crm := f.plan(teamPlan), f.plan(seatPlan)
	d := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: docs.ID})
	c := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: crm.ID, Seats: 1})
	f.seat(c.ID, "usr_1")
	manual := f.grant(entitlements.Entitlement{OrgID: "org_b", PlanID: docs.ID})
	for _, id := range []string{d.ID, c.ID} {
		if _, err := f.svc.Suspend(f.ctx, realm, id, entitlements.SuspendUnpaid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.svc.Suspend(f.ctx, realm, manual.ID, "customer_request"); err != nil {
		t.Fatal(err)
	}
	expire := func(want int) {
		t.Helper()
		if es, err := f.svc.ExpireDue(f.ctx, 1); err != nil || len(es) != want {
			t.Fatalf("expire: %d %v (want %d)", len(es), err, want)
		}
	}
	f.clk.Advance(3 * day)
	// もう一度止めても、日数は最初の停止から数える。
	if _, err := f.svc.Suspend(f.ctx, realm, d.ID, entitlements.SuspendUnpaid); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(4*day - time.Second)
	expire(0)
	f.clk.Advance(time.Second)
	expire(1) // docs は既定の 7 日
	got, _ := f.svc.Entitlement(f.ctx, realm, d.ID)
	if got.Status != entitlements.StatusEnded || !got.EndsAt.Equal(testkit.T0.Add(7*day)) {
		t.Fatalf("docs: %+v", got)
	}
	if until := f.svc.DataRetainedUntil(docs, got); until == nil || !until.Equal(testkit.T0.Add(37*day)) {
		t.Fatalf("retained until: %v", until)
	}
	// crm は連携先の 14 日。途中で支払いが入れば数え直す。
	if _, err := f.svc.Resume(f.ctx, realm, c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Suspend(f.ctx, realm, c.ID, entitlements.SuspendUnpaid); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(14*day - time.Second)
	expire(0)
	f.clk.Advance(time.Second)
	expire(1)
	seats, _ := f.svc.Seats(f.ctx, realm, c.ID)
	if len(seats) != 1 || seats[0].EndReason != entitlements.SeatReleasedEntitlement {
		t.Fatalf("seats: %+v", seats)
	}
	// 未払いでない一時停止は終えない。何度呼んでも同じ。
	f.clk.Advance(365 * day)
	expire(0)
	if got, _ := f.svc.Entitlement(f.ctx, realm, manual.ID); got.Status != entitlements.StatusSuspended {
		t.Fatalf("manual: %+v", got)
	}
}

// 終わりの時刻が過ぎた利用権は、その時刻で終える（状態も ended にする）。
func TestEndsAtExpires(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	end := testkit.T0.Add(time.Hour)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, EndsAt: &end})
	if es, err := f.svc.ExpireDue(f.ctx, 10); err != nil || len(es) != 0 {
		t.Fatalf("before: %v %v", es, err)
	}
	f.clk.Advance(2 * time.Hour)
	if es, err := f.svc.ExpireDue(f.ctx, 10); err != nil || len(es) != 1 || es[0].ID != e.ID {
		t.Fatalf("after: %v %v", es, err)
	}
	got, _ := f.svc.Entitlement(f.ctx, realm, e.ID)
	if got.Status != entitlements.StatusEnded || !got.EndsAt.Equal(end) {
		t.Fatalf("ended: %+v", got)
	}
	// 終えたのと同じトランザクションで、監査ログに送る知らせが残る（理由 expired）。
	ns, err := f.svc.Notices(f.ctx, 10)
	if err != nil || len(ns) != 1 || ns[0].Kind != entitlements.NoticeEntitlementEnded || ns[0].RefID != e.ID || ns[0].Reason != "expired" {
		t.Fatalf("notices: %+v %v", ns, err)
	}
	if err := f.svc.DeleteNotice(f.ctx, realm, ns[0].ID); err != nil {
		t.Fatal(err)
	}
	if ns, _ := f.svc.Notices(f.ctx, 10); len(ns) != 0 {
		t.Fatalf("after delete: %+v", ns)
	}
}

// 所属の見直しでシートを空けると、同じトランザクションで知らせが残る。2 回目は何もしない。
func TestReleaseStaleSeatNotice(t *testing.T) {
	f := setup(t)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: f.plan(seatPlan).ID, Seats: 1})
	a := f.seat(e.ID, "usr_1")
	got, released, err := f.svc.ReleaseStaleSeat(f.ctx, realm, a.ID)
	if err != nil || !released || got.EndReason != entitlements.SeatReleasedMembership {
		t.Fatalf("release: %+v %v %v", got, released, err)
	}
	if _, released, err := f.svc.ReleaseStaleSeat(f.ctx, realm, a.ID); err != nil || released {
		t.Fatalf("second release: %v %v", released, err)
	}
	ns, err := f.svc.Notices(f.ctx, 10)
	if err != nil || len(ns) != 1 || ns[0].Kind != entitlements.NoticeSeatReleased || ns[0].RefID != a.ID || ns[0].Reason != entitlements.SeatReleasedMembership {
		t.Fatalf("notices: %+v %v", ns, err)
	}
}
