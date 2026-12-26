package entitlements_test

import (
	"testing"
	"time"

	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/internal/testkit"
)

func (f *fixture) rule(orgID, planID string, grace time.Duration) entitlements.BenefitRule {
	f.t.Helper()
	r, err := f.svc.CreateBenefitRule(f.ctx, entitlements.BenefitRule{RealmID: realm, OrgID: orgID, PlanID: planID, Grace: grace})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) reconcile(ruleID string, targets ...string) entitlements.BenefitChanges {
	f.t.Helper()
	m := map[string]bool{}
	for _, o := range targets {
		m[o] = true
	}
	ch, err := f.svc.ReconcileBenefit(f.ctx, realm, ruleID, m)
	if err != nil {
		f.t.Fatal(err)
	}
	return ch
}

// 規則は共有 Org が負担し、個人 Org を対象にできるシート制でないプランだけを配る。
func TestBenefitRuleValidation(t *testing.T) {
	f := setup(t)
	diary, crm := f.plan(personalPlan), f.plan(seatPlan)
	_, err := f.svc.CreateBenefitRule(f.ctx, entitlements.BenefitRule{RealmID: realm, OrgID: "org_me", PlanID: diary.ID})
	wantCode(t, err, entitlements.CodeOrgKindNotAllowed)
	_, err = f.svc.CreateBenefitRule(f.ctx, entitlements.BenefitRule{RealmID: realm, OrgID: "org_a", PlanID: f.plan(proPlan).ID})
	wantCode(t, err, entitlements.CodeOrgKindNotAllowed)
	_, err = f.svc.CreateBenefitRule(f.ctx, entitlements.BenefitRule{RealmID: realm, OrgID: "org_a", PlanID: crm.ID})
	wantCode(t, err, entitlements.CodeOrgKindNotAllowed)
	_, err = f.svc.CreateBenefitRule(f.ctx, entitlements.BenefitRule{RealmID: realm, OrgID: "org_a", PlanID: diary.ID, Grace: -time.Second})
	wantCode(t, err, entitlements.CodeInvalidBenefitRule)
	r := f.rule("org_a", diary.ID, 0)
	if got, err := f.svc.BenefitRule(f.ctx, realm, r.ID); err != nil || got.OrgID != "org_a" {
		t.Fatalf("rule: %v %v", got, err)
	}
}

// 場面 3：Org A の福利厚生で、メンバーの個人 Org に個人向けのプランを付ける。所属が終われば猶予の後に終わる。
func TestBenefitLifecycle(t *testing.T) {
	f := setup(t)
	f.org("org_bob", entitlements.OrgPersonal)
	diary := f.plan(personalPlan)
	r := f.rule("org_a", diary.ID, 72*time.Hour)

	f.want("org_me", "usr_me", "diary.write", entitlements.ReasonNotInPlan)
	if ch := f.reconcile(r.ID, "org_me", "org_bob", "org_a", "org_unknown"); ch.Granted != 2 {
		t.Fatalf("grant: %+v", ch)
	}
	d := f.want("org_me", "usr_me", "diary.write", "")
	if len(d.EntitlementIDs) != 1 {
		t.Fatalf("decision: %+v", d)
	}
	ent, _ := f.svc.Entitlement(f.ctx, realm, d.EntitlementIDs[0])
	if ent.Source != entitlements.SourceBenefit || ent.SourceRef != r.ID || ent.PayerOrgID != "org_a" {
		t.Fatalf("benefit entitlement: %+v", ent)
	}
	// 何度呼んでも同じ。
	if ch := f.reconcile(r.ID, "org_me", "org_bob"); ch != (entitlements.BenefitChanges{}) {
		t.Fatalf("again: %+v", ch)
	}

	// bob が抜けた：抜けた時刻から猶予（3 日）の後に終わる。
	left := testkit.T0
	if n, err := f.svc.MemberLeft(f.ctx, realm, "org_a", "org_bob", left); err != nil || n != 1 {
		t.Fatalf("left: %d %v", n, err)
	}
	f.want("org_bob", "usr_bob", "diary.write", "")
	// 見直しで対象に居なくても、予定した終わりは変えない。猶予の間に戻れば予定を外す。
	if ch := f.reconcile(r.ID, "org_me"); ch != (entitlements.BenefitChanges{}) {
		t.Fatalf("reconcile after left: %+v", ch)
	}
	if ch := f.reconcile(r.ID, "org_me", "org_bob"); ch.Restored != 1 {
		t.Fatalf("restore: %+v", ch)
	}
	// もう一度抜けて、猶予が過ぎた。
	if _, err := f.svc.MemberLeft(f.ctx, realm, "org_a", "org_bob", left); err != nil {
		t.Fatal(err)
	}
	f.clk.Advance(73 * time.Hour)
	f.want("org_bob", "usr_bob", "diary.write", entitlements.ReasonNotInPlan)
	// その後に戻れば新しい利用権を作る。
	if ch := f.reconcile(r.ID, "org_me", "org_bob"); ch.Granted != 1 {
		t.Fatalf("rejoin: %+v", ch)
	}
	f.want("org_bob", "usr_bob", "diary.write", "")

	// 所属の終わりが分からないまま対象から外れたら、今から猶予の後に終わる。
	if ch := f.reconcile(r.ID, "org_bob"); ch.Scheduled != 1 {
		t.Fatalf("drop: %+v", ch)
	}
	f.want("org_me", "usr_me", "diary.write", "")
	f.clk.Advance(72 * time.Hour)
	f.want("org_me", "usr_me", "diary.write", entitlements.ReasonNotInPlan)

	// 規則を終えたら、規則の利用権を今終える。終えた規則は見直さない。
	if _, err := f.svc.EndBenefitRule(f.ctx, realm, r.ID); err != nil {
		t.Fatal(err)
	}
	f.want("org_bob", "usr_bob", "diary.write", entitlements.ReasonNotInPlan)
	if ch := f.reconcile(r.ID, "org_me", "org_bob"); ch != (entitlements.BenefitChanges{}) {
		t.Fatalf("ended rule: %+v", ch)
	}
	if rs, err := f.svc.ActiveBenefitRules(f.ctx, "", "", 10); err != nil || len(rs) != 0 {
		t.Fatalf("active: %v %v", rs, err)
	}
}

// 猶予が 0 なら、外れたときにすぐ終える。自腹の契約と重なっても和集合で壊れない。
func TestBenefitNoGraceAndOverlap(t *testing.T) {
	f := setup(t)
	diary := f.plan(personalPlan)
	own := f.grant(entitlements.Entitlement{OrgID: "org_me", PlanID: diary.ID})
	r := f.rule("org_a", diary.ID, 0)
	f.reconcile(r.ID, "org_me")
	if d := f.want("org_me", "usr_me", "diary.write", ""); len(d.EntitlementIDs) != 2 {
		t.Fatalf("overlap: %+v", d)
	}
	if ch := f.reconcile(r.ID); ch.Scheduled != 1 {
		t.Fatalf("drop: %+v", ch)
	}
	if d := f.want("org_me", "usr_me", "diary.write", ""); len(d.EntitlementIDs) != 1 || d.EntitlementIDs[0] != own.ID {
		t.Fatalf("after drop: %+v", d)
	}
}
