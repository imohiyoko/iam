package entitlements_test

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/internal/testkit"
	"github.com/imohiyoko/iam/shared/errs"
)

const realm = "rlm_test"

type fixture struct {
	t   *testing.T
	ctx context.Context
	svc *entitlements.Service
	clk interface{ Advance(time.Duration) }
}

func setup(t *testing.T) *fixture {
	t.Helper()
	svc, clk := testkit.NewEntitlements()
	f := &fixture{t: t, ctx: context.Background(), svc: svc, clk: clk}
	f.org("org_a", entitlements.OrgShared)
	f.org("org_b", entitlements.OrgShared)
	f.org("org_me", entitlements.OrgPersonal)
	return f
}

func (f *fixture) org(id string, k entitlements.OrgKind) {
	f.t.Helper()
	if err := f.svc.SyncOrg(f.ctx, entitlements.Org{ID: id, RealmID: realm, Kind: k}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) plan(p entitlements.Plan) entitlements.Plan {
	f.t.Helper()
	p.RealmID = realm
	if p.Name == "" {
		p.Name = "plan"
	}
	out, err := f.svc.RegisterPlan(f.ctx, p)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fixture) grant(e entitlements.Entitlement) entitlements.Entitlement {
	f.t.Helper()
	e.RealmID = realm
	if e.Source == "" {
		e.Source = entitlements.SourceSubscription
	}
	out, err := f.svc.Grant(f.ctx, e)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func (f *fixture) seat(entID, user string) entitlements.SeatAssignment {
	f.t.Helper()
	a, err := f.svc.AssignSeat(f.ctx, realm, entID, user)
	if err != nil {
		f.t.Fatal(err)
	}
	return a
}

// want は判定の結果を確かめる。reason が空なら許すことを求める。
func (f *fixture) want(org, user, feature, reason string) entitlements.Decision {
	f.t.Helper()
	d, err := f.svc.Check(f.ctx, realm, org, user, feature)
	if err != nil {
		f.t.Fatal(err)
	}
	if d.Allowed != (reason == "") || d.Reason != reason {
		f.t.Fatalf("Check(%s, %s, %s) = allowed %v reason %q, want reason %q", org, user, feature, d.Allowed, d.Reason, reason)
	}
	return d
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *errs.Error
	if !errors.As(err, &e) || e.Code != code {
		t.Fatalf("err = %v, want code %s", err, code)
	}
}

var (
	teamPlan = entitlements.Plan{Service: "docs", Features: []string{"docs.edit"}, Limits: map[string]int64{"docs.projects": 10},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgShared, entitlements.OrgPersonal}, SeatMode: entitlements.SeatsAllMembers}
	proPlan = entitlements.Plan{Service: "docs", Features: []string{"docs.edit", "docs.export"}, Limits: map[string]int64{"docs.projects": 100},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers}
	personalPlan = entitlements.Plan{Service: "diary", Features: []string{"diary.write"},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgPersonal}, SeatMode: entitlements.SeatsAllMembers}
	seatPlan = entitlements.Plan{Service: "crm", Features: []string{"crm.use"},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAssigned}
)

// 場面 1：Org A では使えるが Org B では使えない。
func TestPerOrg(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	f.want("org_a", "usr_1", "docs.edit", "")
	f.want("org_b", "usr_1", "docs.edit", entitlements.ReasonNotInPlan)
}

// 場面 2：個人 Org だけのプランは、共有 Org には付けられない。
func TestPersonalOnly(t *testing.T) {
	f := setup(t)
	p := f.plan(personalPlan)
	_, err := f.svc.Grant(f.ctx, entitlements.Entitlement{RealmID: realm, OrgID: "org_a", PlanID: p.ID, Source: entitlements.SourceSubscription})
	wantCode(t, err, entitlements.CodeOrgKindNotAllowed)
	f.grant(entitlements.Entitlement{OrgID: "org_me", PlanID: p.ID})
	f.want("org_me", "usr_1", "diary.write", "")
	f.want("org_a", "usr_1", "diary.write", entitlements.ReasonNotInPlan)
}

// 場面 3：Org A の福利厚生として、メンバーの個人 Org に付ける。判定は自腹のときと変わらない。
func TestBenefitForPersonalOrg(t *testing.T) {
	f := setup(t)
	p := f.plan(personalPlan)
	end := testkit.T0.Add(30 * 24 * time.Hour)
	e := f.grant(entitlements.Entitlement{OrgID: "org_me", PlanID: p.ID, Source: entitlements.SourceBenefit, SourceRef: "benefit_1",
		PayerOrgID: "org_a", EndsAt: &end})
	if e.PayerOrgID != "org_a" {
		t.Fatalf("payer = %s", e.PayerOrgID)
	}
	f.want("org_me", "usr_1", "diary.write", "")
	f.clk.Advance(30 * 24 * time.Hour)
	f.want("org_me", "usr_1", "diary.write", entitlements.ReasonNotInPlan)
}

// 場面 4：機能はプランに入っているものだけ。複数の利用権は和集合、上限は大きい方。
func TestFeaturesAndLimits(t *testing.T) {
	f := setup(t)
	team, pro := f.plan(teamPlan), f.plan(proPlan)
	f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: team.ID})
	f.want("org_a", "usr_1", "docs.export", entitlements.ReasonNotInPlan)
	d := f.want("org_a", "usr_1", "docs.edit", "")
	if d.Limits["docs.projects"] != 10 {
		t.Fatalf("limits = %v", d.Limits)
	}
	f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: pro.ID})
	f.want("org_a", "usr_1", "docs.export", "")
	d = f.want("org_a", "usr_1", "docs.edit", "")
	if d.Limits["docs.projects"] != 100 || len(d.EntitlementIDs) != 2 {
		t.Fatalf("decision = %+v", d)
	}
}

// 場面 5：シートを割り当てた人だけが使える。
func TestSeats(t *testing.T) {
	f := setup(t)
	p := f.plan(seatPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, Seats: 2})
	s1 := f.seat(e.ID, "usr_1")
	f.seat(e.ID, "usr_2")
	_, err := f.svc.AssignSeat(f.ctx, realm, e.ID, "usr_2")
	wantCode(t, err, entitlements.CodeSeatAssigned)
	_, err = f.svc.AssignSeat(f.ctx, realm, e.ID, "usr_3")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	f.want("org_a", "usr_1", "crm.use", "")
	f.want("org_a", "usr_3", "crm.use", entitlements.ReasonNoSeat)

	// 付け替え
	if err := f.svc.ReleaseSeat(f.ctx, realm, s1.ID, ""); err != nil {
		t.Fatal(err)
	}
	f.want("org_a", "usr_1", "crm.use", entitlements.ReasonNoSeat)
	f.seat(e.ID, "usr_3")
	f.want("org_a", "usr_3", "crm.use", "")

	// 今の割り当てより減らせない。増やすのはすぐ効く
	_, err = f.svc.SetSeats(f.ctx, realm, e.ID, 1)
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	if _, err := f.svc.SetSeats(f.ctx, realm, e.ID, 3); err != nil {
		t.Fatal(err)
	}
	f.seat(e.ID, "usr_1")
}

// シート制でないプランにシートは割り当てない。シート数も持たない。
func TestAllMembersHasNoSeats(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	_, err := f.svc.Grant(f.ctx, entitlements.Entitlement{RealmID: realm, OrgID: "org_a", PlanID: p.ID, Seats: 3, Source: entitlements.SourceSubscription})
	wantCode(t, err, entitlements.CodeInvalidEntitlement)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	_, err = f.svc.AssignSeat(f.ctx, realm, e.ID, "usr_1")
	wantCode(t, err, entitlements.CodeNotSeatBased)
	sp := f.plan(seatPlan)
	_, err = f.svc.Grant(f.ctx, entitlements.Entitlement{RealmID: realm, OrgID: "org_a", PlanID: sp.ID, Source: entitlements.SourceSubscription})
	wantCode(t, err, entitlements.CodeInvalidEntitlement)
}

// 未払いの一時停止：機能は止まり、支払いの後は同じ利用権とシートのまま元どおり。
func TestSuspendAndResume(t *testing.T) {
	f := setup(t)
	p := f.plan(seatPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, Seats: 1})
	f.seat(e.ID, "usr_1")
	if _, err := f.svc.Suspend(f.ctx, realm, e.ID, entitlements.SuspendUnpaid); err != nil {
		t.Fatal(err)
	}
	f.want("org_a", "usr_1", "crm.use", entitlements.ReasonPaymentRequired)
	// シートの無い人にも、止まっているのは支払いのためと返す
	f.want("org_a", "usr_2", "crm.use", entitlements.ReasonPaymentRequired)
	if _, err := f.svc.Resume(f.ctx, realm, e.ID); err != nil {
		t.Fatal(err)
	}
	f.want("org_a", "usr_1", "crm.use", "")
	f.want("org_a", "usr_2", "crm.use", entitlements.ReasonNoSeat)
}

// 一時停止中の利用権と有効な利用権が重なれば、有効な方で使える。
func TestSuspendedAndActiveOverlap(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	own := f.grant(entitlements.Entitlement{OrgID: "org_me", PlanID: p.ID})
	f.grant(entitlements.Entitlement{OrgID: "org_me", PlanID: p.ID, Source: entitlements.SourceBenefit, PayerOrgID: "org_a"})
	if _, err := f.svc.Suspend(f.ctx, realm, own.ID, entitlements.SuspendUnpaid); err != nil {
		t.Fatal(err)
	}
	d := f.want("org_me", "usr_1", "docs.edit", "")
	if len(d.EntitlementIDs) != 1 || d.EntitlementIDs[0] == own.ID {
		t.Fatalf("entitlements = %v", d.EntitlementIDs)
	}
}

// 終了：シートの割り当ても終わり、戻せない。
func TestEnd(t *testing.T) {
	f := setup(t)
	p := f.plan(seatPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, Seats: 1})
	a := f.seat(e.ID, "usr_1")
	if _, err := f.svc.End(f.ctx, realm, e.ID); err != nil {
		t.Fatal(err)
	}
	f.want("org_a", "usr_1", "crm.use", entitlements.ReasonNotInPlan)
	_, err := f.svc.Resume(f.ctx, realm, e.ID)
	wantCode(t, err, entitlements.CodeEntitlementEnded)
	_, err = f.svc.AssignSeat(f.ctx, realm, e.ID, "usr_2")
	wantCode(t, err, entitlements.CodeEntitlementEnded)
	// 割り当ては終わっている（外しても何も変わらない）
	if err := f.svc.ReleaseSeat(f.ctx, realm, a.ID, ""); err != nil {
		t.Fatal(err)
	}
}

// 開始前の利用権は効かない。
func TestNotStarted(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, StartsAt: testkit.T0.Add(time.Hour)})
	f.want("org_a", "usr_1", "docs.edit", entitlements.ReasonNotInPlan)
	f.clk.Advance(time.Hour)
	f.want("org_a", "usr_1", "docs.edit", "")
}

// 同時に割り当ててもシート数を超えない。
func TestAssignSeatConcurrent(t *testing.T) {
	f := setup(t)
	p := f.plan(seatPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, Seats: 3})
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := f.svc.AssignSeat(f.ctx, realm, e.ID, "usr_"+string(rune('a'+i))); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != 3 {
		t.Fatalf("assigned %d seats, want 3", ok)
	}
}

func TestRegisterPlanValidation(t *testing.T) {
	f := setup(t)
	bad := []entitlements.Plan{
		{Name: "x", Service: "Docs", OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers},
		{Name: "x", Service: "docs", Features: []string{"crm.use"}, OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers},
		{Name: "x", Service: "docs", Limits: map[string]int64{"docs.projects": -1}, OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers},
		{Name: "x", Service: "docs", SeatMode: entitlements.SeatsAllMembers},
		{Name: "x", Service: "docs", OrgKinds: []entitlements.OrgKind{"team"}, SeatMode: entitlements.SeatsAllMembers},
		{Name: "x", Service: "docs", OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}},
		{Name: " ", Service: "docs", OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers},
	}
	for _, p := range bad {
		p.RealmID = realm
		_, err := f.svc.RegisterPlan(f.ctx, p)
		wantCode(t, err, entitlements.CodeInvalidPlan)
	}
	p := f.plan(entitlements.Plan{Service: "docs", Features: []string{"docs.b", "docs.a", "docs.a"},
		OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers})
	if !slices.Equal(p.Features, []string{"docs.a", "docs.b"}) {
		t.Fatalf("features = %v", p.Features)
	}
}

func TestSyncOrgKindIsFixed(t *testing.T) {
	f := setup(t)
	err := f.svc.SyncOrg(f.ctx, entitlements.Org{ID: "org_a", RealmID: realm, Kind: entitlements.OrgPersonal})
	if !errors.Is(err, errs.Conflict) {
		t.Fatalf("err = %v", err)
	}
	if err := f.svc.SyncOrg(f.ctx, entitlements.Org{ID: "org_a", RealmID: realm, Kind: entitlements.OrgShared}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckInvalidFeature(t *testing.T) {
	f := setup(t)
	if _, err := f.svc.Check(f.ctx, realm, "org_a", "usr_1", "export"); !errors.Is(err, errs.Invalid) {
		t.Fatalf("err = %v", err)
	}
}
