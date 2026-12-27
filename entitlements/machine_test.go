package entitlements_test

import (
	"errors"
	"testing"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/errs"
)

// サービスアカウントの枠（ADR 0148）。

func seatCount(n int) entitlements.SeatCounts { return entitlements.SeatCounts{Seats: &n} }

func machineCount(n int) entitlements.SeatCounts { return entitlements.SeatCounts{MachineSeats: &n} }

func intp(n int) *int { return &n }

// apiPlan は人は全員、サービスアカウントは割り当てたものだけが API の機能を使えるプラン。
var apiPlan = entitlements.Plan{Service: "docs", Features: []string{"docs.api", "docs.edit"},
	OrgKinds: []entitlements.OrgKind{entitlements.OrgShared}, SeatMode: entitlements.SeatsAllMembers,
	MachineAccess: entitlements.MachineAssigned, MachineFeatures: []string{"docs.api"}}

func (f *fixture) machineSeat(entID, sa string) (entitlements.SeatAssignment, error) {
	f.t.Helper()
	return f.svc.AssignSeat(f.ctx, realm, entID, entitlements.HolderServiceAccount, sa)
}

// wantMachine はサービスアカウントの判定の結果を確かめる。reason が空なら許すことを求める。
func (f *fixture) wantMachine(org, sa, feature, reason string) {
	f.t.Helper()
	d, err := f.svc.Check(f.ctx, realm, org, entitlements.HolderServiceAccount, sa, feature)
	if err != nil {
		f.t.Fatal(err)
	}
	if d.Allowed != (reason == "") || d.Reason != reason {
		f.t.Fatalf("Check(%s, %s, %s) = allowed %v reason %q, want reason %q", org, sa, feature, d.Allowed, d.Reason, reason)
	}
}

// 今までのプラン（machine_access を持たない）は、all_members でもサービスアカウントには開かない（抜け道を閉じる）。
func TestMachineClosedByDefault(t *testing.T) {
	f := setup(t)
	p := f.plan(teamPlan)
	if p.MachineAccess != entitlements.MachineNone || len(p.MachineFeatures) != 0 {
		t.Fatalf("plan = %+v, want machine_access none", p)
	}
	f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	f.want("org_a", "usr_1", "docs.edit", "")
	f.wantMachine("org_a", "sva_1", "docs.edit", entitlements.ReasonNotForServiceAccounts)
	f.wantMachine("org_a", "sva_1", "docs.other", entitlements.ReasonNotInPlan)
	f.wantMachine("org_b", "sva_1", "docs.edit", entitlements.ReasonNotInPlan)
}

// machine_access all は Org のサービスアカウントすべてに、machine_features の機能だけを開く。
func TestMachineAll(t *testing.T) {
	f := setup(t)
	p := apiPlan
	p.MachineAccess = entitlements.MachineAll
	p = f.plan(p)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	f.wantMachine("org_a", "sva_1", "docs.api", "")
	f.wantMachine("org_a", "sva_1", "docs.edit", entitlements.ReasonNotForServiceAccounts)
	if _, err := f.machineSeat(e.ID, "sva_1"); !errors.Is(err, errs.FailedPrecondition) {
		t.Fatalf("assign on machine_access all: err = %v", err)
	}
	if _, err := f.svc.Suspend(f.ctx, realm, e.ID, entitlements.SuspendUnpaid); err != nil {
		t.Fatal(err)
	}
	f.wantMachine("org_a", "sva_1", "docs.api", entitlements.ReasonPaymentRequired)
}

// machine_access assigned は枠を割り当てたものだけ。枠は無料枠と買い足した数まで。人のシートとは別に数える。
func TestMachineAssigned(t *testing.T) {
	f := setup(t)
	p := apiPlan
	p.MachineIncluded = intp(1)
	p = f.plan(p)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, MachineSeats: 1})
	f.want("org_a", "usr_1", "docs.api", "")
	f.wantMachine("org_a", "sva_1", "docs.api", entitlements.ReasonNoSeat)
	if _, err := f.machineSeat(e.ID, "sva_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.machineSeat(e.ID, "sva_1"); !errors.Is(err, errs.Conflict) {
		t.Fatalf("assign twice: err = %v", err)
	}
	a2, err := f.machineSeat(e.ID, "sva_2")
	if err != nil {
		t.Fatal(err)
	}
	if a2.HolderType != entitlements.HolderServiceAccount {
		t.Fatalf("holder = %q", a2.HolderType)
	}
	_, err = f.machineSeat(e.ID, "sva_3")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	f.wantMachine("org_a", "sva_1", "docs.api", "")
	f.wantMachine("org_a", "sva_1", "docs.edit", entitlements.ReasonNotForServiceAccounts)
	f.wantMachine("org_a", "sva_3", "docs.api", entitlements.ReasonNoSeat)
	// サービスアカウントの枠は人の判定に数えず、人のシートは要らない（all_members）。
	f.want("org_a", "sva_1", "docs.api", "")

	// 割り当てより少なくはできない。外せば減らせ、0 にもできる。
	_, err = f.svc.SetSeats(f.ctx, realm, e.ID, machineCount(0))
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	if _, err := f.svc.ReleaseSeat(f.ctx, realm, a2.ID, ""); err != nil {
		t.Fatal(err)
	}
	got, err := f.svc.SetSeats(f.ctx, realm, e.ID, machineCount(0))
	if err != nil || got.MachineSeats != 0 {
		t.Fatalf("SetSeats = %+v, %v", got, err)
	}
	_, err = f.machineSeat(e.ID, "sva_2")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	// all_members のプランの人のシート数は変えられない。
	_, err = f.svc.SetSeats(f.ctx, realm, e.ID, seatCount(3))
	wantCode(t, err, entitlements.CodeNotSeatBased)
}

// 人のシートの割り当てはサービスアカウントの枠に数えず、その逆も同じ。
func TestMachineSeatsSeparateFromUserSeats(t *testing.T) {
	f := setup(t)
	p := seatPlan
	p.Features = []string{"crm.api", "crm.use"}
	p.MachineAccess, p.MachineFeatures, p.MachineIncluded = entitlements.MachineAssigned, []string{"crm.api"}, intp(1)
	p = f.plan(p)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID, Seats: 1})
	f.seat(e.ID, "usr_1")
	if _, err := f.machineSeat(e.ID, "sva_1"); err != nil {
		t.Fatal(err)
	}
	_, err := f.svc.AssignSeat(f.ctx, realm, e.ID, entitlements.HolderUser, "usr_2")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	_, err = f.machineSeat(e.ID, "sva_2")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
	f.want("org_a", "usr_1", "crm.use", "")
	f.want("org_a", "sva_1", "crm.use", entitlements.ReasonNoSeat)
	f.wantMachine("org_a", "sva_1", "crm.api", "")
	f.wantMachine("org_a", "usr_1", "crm.api", entitlements.ReasonNoSeat)
	// 両方を一度に変えられる。
	n, m := 2, 4
	got, err := f.svc.SetSeats(f.ctx, realm, e.ID, entitlements.SeatCounts{Seats: &n, MachineSeats: &m})
	if err != nil || got.Seats != 2 || got.MachineSeats != 4 {
		t.Fatalf("SetSeats = %+v, %v", got, err)
	}
	if _, err := f.svc.SetSeats(f.ctx, realm, e.ID, entitlements.SeatCounts{}); !errors.Is(err, errs.Invalid) {
		t.Fatalf("empty SetSeats: err = %v", err)
	}
}

// 無料枠は「プランの上書き → 連携先の値 → 全体の値 → 既定値 3」の順で引く。
func TestMachineIncluded(t *testing.T) {
	f := setup(t)
	byPlan := apiPlan
	byPlan.MachineIncluded = intp(0)
	cases := []struct {
		name     string
		settings entitlements.Settings
		plan     entitlements.Plan
		want     int
	}{
		{"default", entitlements.Settings{}, apiPlan, entitlements.DefaultMachineIncluded},
		{"realm", entitlements.Settings{Default: entitlements.Timing{MachineIncluded: intp(5)}}, apiPlan, 5},
		{"service", entitlements.Settings{Default: entitlements.Timing{MachineIncluded: intp(5)},
			Services: map[string]entitlements.Timing{"docs": {MachineIncluded: intp(0)}}}, apiPlan, 0},
		{"other service", entitlements.Settings{Services: map[string]entitlements.Timing{"crm": {MachineIncluded: intp(9)}}}, apiPlan, 3},
		{"plan", entitlements.Settings{Services: map[string]entitlements.Timing{"docs": {MachineIncluded: intp(7)}}}, byPlan, 0},
	}
	for _, c := range cases {
		f.svc.Settings = c.settings
		if got := f.svc.MachineIncluded(c.plan); got != c.want {
			t.Errorf("%s: MachineIncluded = %d, want %d", c.name, got, c.want)
		}
	}
	f.svc.Settings = entitlements.Settings{}
	if got := f.svc.MachineIncluded(teamPlan); got != 0 {
		t.Errorf("machine_access none: MachineIncluded = %d, want 0", got)
	}

	// 連携先の値で枠の数が決まる。
	f.svc.Settings = entitlements.Settings{Services: map[string]entitlements.Timing{"docs": {MachineIncluded: intp(1)}}}
	p := f.plan(apiPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	if _, err := f.machineSeat(e.ID, "sva_1"); err != nil {
		t.Fatal(err)
	}
	_, err := f.machineSeat(e.ID, "sva_2")
	wantCode(t, err, entitlements.CodeSeatsExhausted)
}

func TestMachinePlanValidation(t *testing.T) {
	f := setup(t)
	bad := []func(*entitlements.Plan){
		func(p *entitlements.Plan) { p.MachineAccess = "some" },
		func(p *entitlements.Plan) { p.MachineFeatures = nil },
		func(p *entitlements.Plan) { p.MachineFeatures = []string{"docs.unknown"} },
		func(p *entitlements.Plan) { p.MachineIncluded = intp(-1) },
		func(p *entitlements.Plan) { p.MachineAccess = entitlements.MachineAll; p.MachineIncluded = intp(1) },
		func(p *entitlements.Plan) { p.MachineAccess = entitlements.MachineNone },
		func(p *entitlements.Plan) { p.MachineAccess = ""; p.MachineFeatures = nil; p.MachineIncluded = intp(1) },
	}
	for _, mut := range bad {
		p := apiPlan
		p.RealmID, p.Name = realm, "plan"
		mut(&p)
		_, err := f.svc.RegisterPlan(f.ctx, p)
		wantCode(t, err, entitlements.CodeInvalidPlan)

	}
	// 機能は並べ直して重複を除く。
	p := apiPlan
	p.Features = []string{"docs.edit", "docs.api", "docs.b"}
	p.MachineFeatures = []string{"docs.b", "docs.api", "docs.b"}
	got := f.plan(p)
	if len(got.MachineFeatures) != 2 || got.MachineFeatures[0] != "docs.api" || got.MachineFeatures[1] != "docs.b" {
		t.Fatalf("machine_features = %v", got.MachineFeatures)
	}

	// machine_seats は assigned のときだけ。
	team := f.plan(teamPlan)
	_, err := f.svc.Grant(f.ctx, entitlements.Entitlement{RealmID: realm, OrgID: "org_a", PlanID: team.ID, Source: entitlements.SourceManual, MachineSeats: 1})
	wantCode(t, err, entitlements.CodeInvalidEntitlement)
	api := f.plan(apiPlan)
	_, err = f.svc.Grant(f.ctx, entitlements.Entitlement{RealmID: realm, OrgID: "org_a", PlanID: api.ID, Source: entitlements.SourceManual, MachineSeats: -1})
	wantCode(t, err, entitlements.CodeInvalidEntitlement)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: team.ID})
	_, err = f.svc.SetSeats(f.ctx, realm, e.ID, machineCount(1))
	wantCode(t, err, entitlements.CodeNotSeatBased)
	if _, err := f.svc.AssignSeat(f.ctx, realm, e.ID, "robot", "sva_1"); !errors.Is(err, errs.Invalid) {
		t.Fatalf("bad holder: err = %v", err)
	}
	if _, err := f.svc.Check(f.ctx, realm, "org_a", "robot", "sva_1", "docs.edit"); !errors.Is(err, errs.Invalid) {
		t.Fatalf("bad holder check: err = %v", err)
	}
}

// 所属の見直しでサービスアカウントの枠を空けると、理由は service_account_ended。人のシートの出来事は枠に触れない。
func TestMachineSeatRelease(t *testing.T) {
	f := setup(t)
	p := f.plan(apiPlan)
	e := f.grant(entitlements.Entitlement{OrgID: "org_a", PlanID: p.ID})
	a, err := f.machineSeat(e.ID, "sva_1")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := f.svc.ReleaseMemberSeats(f.ctx, realm, "org_a", "sva_1", entitlements.SeatReleasedMembership); err != nil || n != 0 {
		t.Fatalf("ReleaseMemberSeats = %d, %v", n, err)
	}
	got, released, err := f.svc.ReleaseStaleSeat(f.ctx, realm, a.ID)
	if err != nil || !released || got.EndReason != entitlements.SeatReleasedServiceAccount {
		t.Fatalf("ReleaseStaleSeat = %+v, %v, %v", got, released, err)
	}
}
