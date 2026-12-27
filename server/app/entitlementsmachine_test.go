package app

import (
	"context"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// orgServiceAccount は Org（外部 ID。空なら realm）に属するサービスアカウントを作り、その ID を返す。
func (l *loginEnv) orgServiceAccount(t *testing.T, orgID, name string) string {
	t.Helper()
	sa := port.ServiceAccount{ID: id.NewExternal(id.ServiceAccount), RealmID: l.a.realm.ID, Name: name, CreatedAt: l.a.deps.Clock.Now()}
	if err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		if orgID != "" {
			o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, orgID)
			if err != nil {
				return err
			}
			sa.OrgID = o.ID
		}
		return tx.ServiceAccounts().Create(ctx, sa)
	}); err != nil {
		t.Fatal(err)
	}
	return sa.ID
}

// サービスアカウントの枠（ADR 0147）：プランの登録、割り当て、判定、枠の数の変更、見直しでの解放。
func TestEntitlementsServiceAccountSeats(t *testing.T) {
	l := entitlementsEnv(t)
	ctx := context.Background()
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	aliceID := l.userID(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	other := l.sharedOrg(t, alice, "Other")
	bot1, bot2 := l.orgServiceAccount(t, team, "bot1"), l.orgServiceAccount(t, team, "bot2")
	foreign, realmSA := l.orgServiceAccount(t, other, "foreign"), l.orgServiceAccount(t, "", "operator")

	// machine_access を省いたプランはサービスアカウントに開かない（all_members でも通らない）。
	code, legacy := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Legacy",
		"features": []string{"app.use"}, "org_kinds": []string{"shared"}, "seat_mode": "all_members"})
	if code != 201 || legacy["machine_access"] != "none" || len(legacy["machine_features"].([]any)) != 0 || legacy["machine_included"] != nil {
		t.Fatalf("legacy plan: %d %v", code, legacy)
	}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": legacy["id"],
		"source": "subscription"}); code != 201 {
		t.Fatalf("grant legacy: %d %v", code, out)
	}
	check := func(subject, feat, reason string) {
		t.Helper()
		code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements:check", map[string]any{"org_id": team, "user_id": subject, "feature": feat})
		if code != 200 || out["allowed"] != (reason == "") || (reason != "" && out["reason"] != reason) {
			t.Fatalf("check %s %s: %d %v (want %q)", subject, feat, code, out, reason)
		}
	}
	check(aliceID, "app.use", "")
	check(bot1, "app.use", entitlements.ReasonNotForServiceAccounts)

	// 形の誤り。
	bad := map[string]any{"service": "app", "name": "Bad", "features": []string{"app.use"}, "org_kinds": []string{"shared"},
		"seat_mode": "all_members", "machine_access": "assigned", "machine_features": []string{"app.other"}}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", bad); code != 400 || out["error"] != entitlements.CodeInvalidPlan {
		t.Fatalf("machine feature outside features: %d %v", code, out)
	}

	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "API",
		"features": []string{"app.api", "app.use"}, "org_kinds": []string{"shared"}, "seat_mode": "all_members",
		"machine_access": "assigned", "machine_features": []string{"app.api"}, "machine_included": 1})
	if code != 201 || p["machine_access"] != "assigned" || p["machine_included"] != float64(1) {
		t.Fatalf("plan: %d %v", code, p)
	}
	if ev := l.lastAudit(t, "entitlement_plan.created"); ev.Details["machine_access"] != "assigned" {
		t.Fatalf("plan audit: %v", ev.Details)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": p["id"], "machine_seats": 1,
		"source": "subscription"})
	if code != 201 || e["machine_seats"] != float64(1) || e["machine_capacity"] != float64(2) {
		t.Fatalf("grant: %d %v", code, e)
	}
	entID := e["id"].(string)
	base := "/v1/admin/entitlements/" + entID
	assign := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		return l.adminDo(t, "POST", owner, base+"/seat-assignments", body)
	}
	check(bot1, "app.api", entitlements.ReasonNoSeat)

	// 割り当ては user_id か service_account_id のどちらか 1 つ。
	if code, out := assign(map[string]any{}); code != 400 {
		t.Fatalf("empty: %d %v", code, out)
	}
	if code, out := assign(map[string]any{"user_id": aliceID, "service_account_id": bot1}); code != 400 {
		t.Fatalf("both: %d %v", code, out)
	}
	// ほかの Org や realm のサービスアカウント、無いものは断る。
	for _, sa := range []string{foreign, realmSA} {
		if code, out := assign(map[string]any{"service_account_id": sa}); code != 409 || out["error"] != codeNotAMember {
			t.Fatalf("assign %s: %d %v", sa, code, out)
		}
	}
	if code, out := assign(map[string]any{"service_account_id": id.NewExternal(id.ServiceAccount)}); code != 404 {
		t.Fatalf("missing service account: %d %v", code, out)
	}
	// 人のシート制でないプランに人は割り当てられない。
	if code, out := assign(map[string]any{"user_id": aliceID}); code != 409 || out["error"] != entitlements.CodeNotSeatBased {
		t.Fatalf("assign user on all_members: %d %v", code, out)
	}
	code, s1 := assign(map[string]any{"service_account_id": bot1})
	if code != 201 || s1["holder_type"] != "service_account" || s1["service_account_id"] != bot1 || s1["user_id"] != nil {
		t.Fatalf("assign bot1: %d %v", code, s1)
	}
	if ev := l.lastAudit(t, "entitlement_seat.assigned"); ev.Details["service_account_id"] != bot1 || ev.Details["user_id"] != nil {
		t.Fatalf("assign audit: %v", ev.Details)
	}
	if code, out := assign(map[string]any{"service_account_id": bot2}); code != 201 {
		t.Fatalf("assign bot2: %d %v", code, out)
	}
	third := l.orgServiceAccount(t, team, "bot3")
	if code, out := assign(map[string]any{"service_account_id": third}); code != 409 || out["error"] != entitlements.CodeSeatsExhausted {
		t.Fatalf("assign beyond capacity: %d %v", code, out)
	}
	check(bot1, "app.api", "")
	check(bot1, "app.use", entitlements.ReasonNotForServiceAccounts)
	check(aliceID, "app.api", "")

	// 枠の数の変更：割り当てより少なくはできない。増やせば割り当てられる。
	if code, out := l.adminDo(t, "POST", owner, base+":set-seats", map[string]any{"machine_seats": 0}); code != 409 ||
		out["error"] != entitlements.CodeSeatsExhausted {
		t.Fatalf("shrink below assigned: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, base+":set-seats", map[string]any{}); code != 400 {
		t.Fatalf("empty set-seats: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, base+":set-seats", map[string]any{"seats": 3}); code != 409 || out["error"] != entitlements.CodeNotSeatBased {
		t.Fatalf("seats on all_members: %d %v", code, out)
	}
	code, out := l.adminDo(t, "POST", owner, base+":set-seats", map[string]any{"machine_seats": 2})
	if code != 200 || out["machine_seats"] != float64(2) || out["machine_capacity"] != float64(3) {
		t.Fatalf("grow: %d %v", code, out)
	}
	if ev := l.lastAudit(t, "entitlement.seats_changed"); ev.Details["machine_seats"] != float64(2) || ev.Details["previous_machine_seats"] != float64(1) {
		t.Fatalf("seats audit: %v", ev.Details)
	}
	if code, out := assign(map[string]any{"service_account_id": third}); code != 201 {
		t.Fatalf("assign after grow: %d %v", code, out)
	}

	// Org やサービスアカウントの一時的な停止では、見直しで枠を空けない（人のシートと同じ。停止を解けば元の枠で使える）。
	if err := l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, team)
		if err != nil {
			return err
		}
		now := l.a.deps.Clock.Now()
		end := now.Add(24 * time.Hour)
		for _, x := range []struct {
			typ port.SuspensionTarget
			id  string
		}{{port.SuspensionTargetOrg, o.ID}, {port.SuspensionTargetServiceAccount, bot1}} {
			if err := tx.Suspensions().Create(ctx, port.Suspension{ID: id.New(id.Suspension), PublicID: id.NewExternal(id.Suspension),
				RealmID: l.a.realm.ID, TargetType: x.typ, TargetID: x.id, Category: "billing", StartsAt: now, EndsAt: &end,
				CreatedAt: now}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.a.entFollow.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	if got := l.openSeatsOf(t, entID); len(got) != 3 {
		t.Fatalf("after suspending: %v", got)
	}

	// 削除したサービスアカウントの枠は、見直しで空く（理由 service_account_ended）。
	if err := l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		return tx.ServiceAccounts().SetDeleted(ctx, l.a.realm.ID, bot2, l.a.deps.Clock.Now())
	}); err != nil {
		t.Fatal(err)
	}
	if err := l.a.entFollow.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	got := l.openSeatsOf(t, entID)
	if _, ok := got[bot2]; ok || len(got) != 2 {
		t.Fatalf("after deleting bot2: %v", got)
	}
	code, list := l.adminDo(t, "GET", owner, base+"/seat-assignments", nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, list)
	}
	ended := false
	for _, x := range list["seats"].([]any) {
		a := x.(map[string]any)
		if a["service_account_id"] == bot2 {
			ended = a["end_reason"] == entitlements.SeatReleasedServiceAccount
		}
	}
	if !ended {
		t.Fatalf("bot2 seat: %v", list)
	}
	if ev := l.lastAudit(t, "entitlement_seat.released"); ev.Details["reason"] != entitlements.SeatReleasedServiceAccount ||
		ev.Details["service_account_id"] != bot2 || ev.Details["user_id"] != nil {
		t.Fatalf("release audit: %v", ev.Details)
	}
}
