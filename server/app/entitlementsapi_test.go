package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	entmemory "github.com/imohiyoko/iam/adapters/entitlements/memory"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// entitlementsEnv はフィーチャー entitlements を有効にした環境（ADR 0131）。
func entitlementsEnv(t *testing.T) *loginEnv {
	t.Helper()
	binary := []feature.Feature{{Name: feature.Org, DataVersion: 1}, entitlements.Feature}
	return newLoginEnvDeps(t, func(c *config.Config) { c.Features = &[]string{feature.Org, feature.Entitlements} }, binary,
		func(d *Deps) { d.Entitlements = entmemory.New() })
}

// personalOrgID はユーザー（メール）の個人 Org の外部 ID。
func (l *loginEnv) personalOrgID(t *testing.T, email string) string {
	t.Helper()
	uid := l.internalUserID(t, l.userID(t, email))
	var out string
	if err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetPersonal(ctx, l.a.realm.ID, uid)
		out = o.PublicID
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestEntitlementsAdminAPI(t *testing.T) {
	l := entitlementsEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, billing := l.operator(t, "billing@example.com", role.RealmBilling)
	_, support := l.operator(t, "support@example.com", role.RealmSupport)
	_, alice := l.login(t, "alice@example.com")
	l.login(t, "bob@example.com")
	aliceID, bobID := l.userID(t, "alice@example.com"), l.userID(t, "bob@example.com")
	team := l.sharedOrg(t, alice, "Team")
	personal := l.personalOrgID(t, "alice@example.com")

	plan := map[string]any{"service": "app", "name": "Team", "features": []string{"app.export", "app.use"},
		"limits": map[string]int64{"app.projects": 10}, "org_kinds": []string{"shared"}, "seat_mode": "assigned"}
	if code, out := l.adminDo(t, "POST", support, "/v1/admin/entitlement-plans", plan); code != 403 {
		t.Fatalf("support creates a plan: %d %v", code, out)
	}
	// 連携先の名前は登録済みのカタログの接頭辞の下だけ。
	bad := map[string]any{"service": "nope", "name": "X", "features": []string{"nope.use"}, "org_kinds": []string{"shared"}, "seat_mode": "assigned"}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", bad); code != 400 || out["error"] != entitlements.CodeInvalidPlan {
		t.Fatalf("unknown service: %d %v", code, out)
	}
	code, p := l.adminDo(t, "POST", billing, "/v1/admin/entitlement-plans", plan)
	if code != 201 || p["seat_mode"] != "assigned" || len(p["features"].([]any)) != 2 {
		t.Fatalf("create plan: %d %v", code, p)
	}
	planID := p["id"].(string)
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/entitlement-plans/"+planID, nil); code != 200 || out["name"] != "Team" {
		t.Fatalf("get plan: %d %v", code, out)
	}
	if ev := l.lastAudit(t, "entitlement_plan.created"); ev.Details["plan_id"] != planID {
		t.Fatalf("audit: %v", ev.Details)
	}

	// 個人 Org には付けられない（プランの対象は shared）。
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": personal, "plan_id": planID, "seats": 1,
		"source": "subscription"}); code != 409 || out["error"] != entitlements.CodeOrgKindNotAllowed {
		t.Fatalf("personal org: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": "org_missing", "plan_id": planID, "seats": 1,
		"source": "subscription"}); code != 404 {
		t.Fatalf("missing org: %d %v", code, out)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": planID, "seats": 1,
		"source": "subscription", "source_ref": "sub_123"})
	if code != 201 || e["status"] != "active" || e["payer_org_id"] != team || e["source_ref"] != "sub_123" {
		t.Fatalf("grant: %d %v", code, e)
	}
	entID := e["id"].(string)
	base := "/v1/admin/entitlements/" + entID
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/orgs/"+team+"/entitlements", nil); code != 200 || len(out["entitlements"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}

	// シートは Org の使えるメンバーにだけ、シート数まで。
	if code, out := l.adminDo(t, "POST", owner, base+"/seat-assignments", map[string]any{"user_id": bobID}); code != 409 || out["error"] != codeNotAMember {
		t.Fatalf("non-member: %d %v", code, out)
	}
	code, seat := l.adminDo(t, "POST", owner, base+"/seat-assignments", map[string]any{"user_id": aliceID})
	if code != 201 || seat["user_id"] != aliceID {
		t.Fatalf("assign: %d %v", code, seat)
	}
	if code, out := l.adminDo(t, "POST", owner, base+"/seat-assignments", map[string]any{"user_id": aliceID}); code != 409 || out["error"] != entitlements.CodeSeatAssigned {
		t.Fatalf("assign twice: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, base+":set-seats", map[string]any{"seats": 3}); code != 200 || out["seats"] != float64(3) {
		t.Fatalf("set seats: %d %v", code, out)
	}
	if ev := l.lastAudit(t, "entitlement.seats_changed"); ev.Details["previous_seats"] != 1 && ev.Details["previous_seats"] != float64(1) {
		t.Fatalf("audit: %v", ev.Details)
	}

	// 一時停止しても割り当ては残り、解けば元どおり。
	if code, out := l.adminDo(t, "POST", owner, base+":suspend", map[string]any{"reason": entitlements.SuspendUnpaid}); code != 200 ||
		out["status"] != "suspended" || out["suspend_reason"] != "unpaid" || out["suspended_at"] == nil {
		t.Fatalf("suspend: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, base+":resume", nil); code != 200 || out["status"] != "active" || out["suspend_reason"] != nil {
		t.Fatalf("resume: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "GET", owner, base+"/seat-assignments", nil); code != 200 || len(out["seats"].([]any)) != 1 {
		t.Fatalf("seats: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-seat-assignments/"+seat["id"].(string)+":release", nil); code != 200 ||
		out["end_reason"] != "released" {
		t.Fatalf("release: %d %v", code, out)
	}

	// 終えたら変えられない。
	code, ended := l.adminDo(t, "POST", owner, base+":end", nil)
	if code != 200 || ended["status"] != "ended" || ended["ends_at"] == nil {
		t.Fatalf("end: %d %v", code, ended)
	}
	// 連携先がデータを残す期限は、終わりから既定の 30 日。
	endsAt, _ := time.Parse(time.RFC3339Nano, ended["ends_at"].(string))
	if until, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(ended["data_retained_until"])); !until.Equal(endsAt.Add(30 * 24 * time.Hour)) {
		t.Fatalf("data_retained_until: %v", ended)
	}
	if code, out := l.adminDo(t, "POST", owner, base+":resume", nil); code != 409 || out["error"] != entitlements.CodeEntitlementEnded {
		t.Fatalf("resume ended: %d %v", code, out)
	}
	for _, typ := range []string{"entitlement.granted", "entitlement.suspended", "entitlement.resumed", "entitlement.ended",
		"entitlement_seat.assigned", "entitlement_seat.released"} {
		if len(l.auditOf(t, typ)) == 0 {
			t.Errorf("no audit %s", typ)
		}
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/entitlements/ent_missing", nil); code != 404 {
		t.Fatalf("missing: %d %v", code, out)
	}
}

// 個人 Org のシートは持ち主だけに割り当てられる。
func TestEntitlementsPersonalSeat(t *testing.T) {
	l := entitlementsEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	l.login(t, "alice@example.com")
	l.login(t, "bob@example.com")
	personal := l.personalOrgID(t, "alice@example.com")
	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Solo",
		"features": []string{"app.use"}, "org_kinds": []string{"personal"}, "seat_mode": "assigned"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": personal, "plan_id": p["id"], "seats": 1, "source": "trial"})
	if code != 201 {
		t.Fatalf("grant: %d %v", code, e)
	}
	path := "/v1/admin/entitlements/" + e["id"].(string) + "/seat-assignments"
	if code, out := l.adminDo(t, "POST", owner, path, map[string]any{"user_id": l.userID(t, "bob@example.com")}); code != 409 || out["error"] != codeNotAMember {
		t.Fatalf("other user: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, path, map[string]any{"user_id": l.userID(t, "alice@example.com")}); code != 201 {
		t.Fatalf("owner: %d %v", code, out)
	}
	// 個人 Org の持ち主のシートは、所属の見直しで空かない（個人 Org に Membership は要らない）。
	if err := l.a.entFollow.sweepSeats(context.Background(), l.a.deps.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if got := l.openSeatsOf(t, e["id"].(string)); len(got) != 1 {
		t.Fatalf("personal seat after sweep: %v", got)
	}
}

func TestEntitlementsAPIDisabled(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/entitlement-plans/pln_x", nil); code != 404 || out["error"] != codeEntitlementsDisabled {
		t.Fatalf("while off: %d %v", code, out)
	}
}

// 判定の API は、呼び出し元が受け持つカタログ（連携先）の機能に限る。理由のコードで場面を分ける。
func TestEntitlementCheckAPI(t *testing.T) {
	l := entitlementsEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	appID, appChecker := l.operator(t, "app-api@example.com", role.RealmSupport)
	_, support := l.operator(t, "support@example.com", role.RealmSupport)
	_, alice := l.login(t, "alice@example.com")
	l.login(t, "bob@example.com")
	aliceID, bobID := l.userID(t, "alice@example.com"), l.userID(t, "bob@example.com")
	team := l.sharedOrg(t, alice, "Team")
	checker := roleWithPerms(t, l, owner, "app-checker", role.PermAuthzCheck)
	if code, out := l.admin(t, "/v1/admin/role-bindings", owner, map[string]any{"role": checker, "principal_type": "user", "principal_id": appID,
		"resource_type": "permission_catalog", "resource_id": "app"}); code != 201 {
		t.Fatalf("bind checker: %d %v", code, out)
	}
	if code, out := l.admin(t, "/v1/admin/permission-catalogs", owner, map[string]any{"prefix": "other", "display_name": "Other",
		"permissions": []map[string]any{{"name": "other.doc:read"}}}); code != 201 {
		t.Fatalf("catalog: %d %v", code, out)
	}
	check := func(bearer, user, feat string) (int, map[string]any) {
		t.Helper()
		return l.adminDo(t, "POST", bearer, "/v1/admin/entitlements:check", map[string]any{"org_id": team, "user_id": user, "feature": feat})
	}
	want := func(user, feat, reason string) map[string]any {
		t.Helper()
		code, out := check(appChecker, user, feat)
		if code != 200 || out["allowed"] != (reason == "") || (reason != "" && out["reason"] != reason) {
			t.Fatalf("%s %s: %d %v (want %q)", user, feat, code, out, reason)
		}
		return out
	}
	want(aliceID, "app.use", entitlements.ReasonNotInPlan)

	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Team",
		"features": []string{"app.use"}, "limits": map[string]int64{"app.projects": 10}, "org_kinds": []string{"shared"}, "seat_mode": "assigned"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": p["id"], "seats": 1, "source": "subscription"})
	if code != 201 {
		t.Fatalf("grant: %d %v", code, e)
	}
	base := "/v1/admin/entitlements/" + e["id"].(string)
	if code, out := l.adminDo(t, "POST", owner, base+"/seat-assignments", map[string]any{"user_id": aliceID}); code != 201 {
		t.Fatalf("assign: %d %v", code, out)
	}
	out := want(aliceID, "app.use", "")
	if out["stale_if_error"] != float64(24*60*60) {
		t.Fatalf("stale_if_error: %v", out)
	}
	if lim := out["limits"].(map[string]any); lim["app.projects"] != float64(10) {
		t.Fatalf("limits: %v", out)
	}
	if ids := out["entitlement_ids"].([]any); len(ids) != 1 || ids[0] != e["id"] {
		t.Fatalf("entitlement_ids: %v", out)
	}
	want(bobID, "app.use", entitlements.ReasonNoSeat)
	want(aliceID, "app.export", entitlements.ReasonNotInPlan)
	if code, out := l.adminDo(t, "POST", owner, base+":suspend", map[string]any{"reason": "unpaid"}); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	want(aliceID, "app.use", entitlements.ReasonPaymentRequired)

	// ほかの連携先の機能と、authz:check の無い呼び出し元は 403。名前の形の誤りは 400。
	if code, out := check(appChecker, aliceID, "other.use"); code != 403 {
		t.Fatalf("other catalog: %d %v", code, out)
	}
	if code, out := check(support, aliceID, "app.use"); code != 403 {
		t.Fatalf("no authz:check: %d %v", code, out)
	}
	if code, out := check(owner, aliceID, "Bad Feature"); code != 400 || out["error"] != "invalid_feature" {
		t.Fatalf("bad feature: %d %v", code, out)
	}
	// カタログの単位の authz:check しか持たない連携先にも、形の誤りは 400。
	for _, bad := range []string{"app.", "app", ""} {
		if code, out := check(appChecker, aliceID, bad); code != 400 || out["error"] != "invalid_feature" {
			t.Fatalf("bad feature %q by app checker: %d %v", bad, code, out)
		}
	}
	long := strings.Repeat("u", 65)
	if code, out := check(appChecker, long, "app.use"); code != 400 || out["error"] != "invalid_request" {
		t.Fatalf("long user_id: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", "", "/v1/admin/entitlements:check", map[string]any{"org_id": team, "user_id": aliceID, "feature": "app."}); code != 401 {
		t.Fatalf("unauthenticated bad input: %d %v", code, out)
	}
	if code, out := check(owner, aliceID, "app.use"); code != 200 || out["reason"] != entitlements.ReasonPaymentRequired {
		t.Fatalf("realm checker: %d %v", code, out)
	}
}

func TestEntitlementCheckDisabled(t *testing.T) {
	l := newLoginEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements:check", map[string]any{"org_id": "org_x", "user_id": "usr_x", "feature": "app.use"})
	if code != 404 || out["error"] != codeEntitlementsDisabled {
		t.Fatalf("while off: %d %v", code, out)
	}
}

// IAM の出来事で、所属の終わった人のシートを空け、消した Org の利用権を終える（ADR 0131 の実装 4）。
func TestEntitlementsFollowIAMEvents(t *testing.T) {
	l := entitlementsEnv(t)
	ctx := context.Background()
	f := l.a.entFollow
	// 初めて動くときは今の最後から読む（それより前は直すものが無い）。
	if n, err := f.Flush(ctx); err != nil || n != 0 {
		t.Fatalf("first flush: %d %v", n, err)
	}
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	bob := l.joinOrg(t, alice, team, "bob@example.com")
	bobID := l.userID(t, "bob@example.com")
	// Org の作成で種類が写る。
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.a.entitlements.SyncOrg(ctx, entitlements.Org{ID: team, RealmID: l.a.realm.ID, Kind: entitlements.OrgPersonal}); err == nil {
		t.Fatal("org kind was not synced from org.created")
	}

	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Team",
		"features": []string{"app.use"}, "org_kinds": []string{"shared"}, "seat_mode": "assigned"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": p["id"], "seats": 2, "source": "subscription"})
	if code != 201 {
		t.Fatalf("grant: %d %v", code, e)
	}
	entID := e["id"].(string)
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements/"+entID+"/seat-assignments", map[string]any{"user_id": bobID}); code != 201 {
		t.Fatalf("assign: %d %v", code, out)
	}
	if code, body := l.mePost(t, bob, "/v1/me/orgs/"+team+":leave", nil); code != 204 {
		t.Fatalf("leave: %d %v", code, body)
	}
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	seats, err := l.a.entitlements.Seats(ctx, l.a.realm.ID, entID)
	if err != nil || len(seats) != 1 || seats[0].EndReason != entitlements.SeatReleasedMembership || seats[0].EndsAt == nil {
		t.Fatalf("seat after leaving: %v %v", seats, err)
	}
	// 何度届いても同じ（位置を戻して読み直す）。
	if err := l.a.entitlements.SetCursor(ctx, entEventsCursor, 0); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := f.Flush(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if n < f.Batch {
			break
		}
	}
	if s2, _ := l.a.entitlements.Seats(ctx, l.a.realm.ID, entID); len(s2) != 1 || !s2[0].EndsAt.Equal(*seats[0].EndsAt) {
		t.Fatalf("replay changed the seat: %v", s2)
	}

	// Org を消したら利用権を終える。
	if err := f.apply(ctx, audit.Event{Type: "org.deleted", Result: audit.ResultSuccess, RealmID: l.a.realm.ID, OrgID: team}); err != nil {
		t.Fatal(err)
	}
	if got, err := l.a.entitlements.Entitlement(ctx, l.a.realm.ID, entID); err != nil || got.Status != entitlements.StatusEnded {
		t.Fatalf("after org deleted: %v %v", got, err)
	}
	if err := f.apply(ctx, audit.Event{Type: "org.deleted", Result: audit.ResultSuccess, RealmID: l.a.realm.ID, OrgID: team}); err != nil {
		t.Fatalf("replay org.deleted: %v", err)
	}
}

// 福利厚生：Org A のメンバーの個人 Org に、A の負担で個人向けのプランを付ける。抜けたら猶予の後に終わる（ADR 0131 の場面 3）。
func TestBenefitRulesAPI(t *testing.T) {
	l := entitlementsEnv(t)
	ctx := context.Background()
	f := l.a.entFollow
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	alicePersonal := l.personalOrgID(t, "alice@example.com")
	aliceID := l.userID(t, "alice@example.com")

	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Personal",
		"features": []string{"app.diary"}, "org_kinds": []string{"personal"}, "seat_mode": "all_members"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/orgs/"+alicePersonal+"/benefit-rules", map[string]any{"plan_id": p["id"]}); code != 409 ||
		out["error"] != entitlements.CodeOrgKindNotAllowed {
		t.Fatalf("personal payer: %d %v", code, out)
	}
	code, r := l.adminDo(t, "POST", owner, "/v1/admin/orgs/"+team+"/benefit-rules", map[string]any{"plan_id": p["id"], "grace_days": 3})
	if code != 201 || r["grace_days"] != float64(3) {
		t.Fatalf("rule: %d %v", code, r)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/orgs/"+team+"/benefit-rules", nil); code != 200 || len(out["rules"].([]any)) != 1 {
		t.Fatalf("list: %d %v", code, out)
	}
	check := func(orgID, userID string) map[string]any {
		t.Helper()
		code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements:check", map[string]any{"org_id": orgID, "user_id": userID, "feature": "app.diary"})
		if code != 200 {
			t.Fatalf("check: %d %v", code, out)
		}
		return out
	}
	// 作った時点のメンバー（オーナーの alice）にはすぐ付く。
	if out := check(alicePersonal, aliceID); out["allowed"] != true {
		t.Fatalf("alice: %v", out)
	}
	// 招待を受けたメンバーには、出来事で付く。
	bob := l.joinOrg(t, alice, team, "bob@example.com")
	bobPersonal, bobID := l.personalOrgID(t, "bob@example.com"), l.userID(t, "bob@example.com")
	if out := check(bobPersonal, bobID); out["allowed"] != false {
		t.Fatalf("bob before events: %v", out)
	}
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if out := check(bobPersonal, bobID); out["allowed"] != true {
		t.Fatalf("bob after joining: %v", out)
	}
	// 抜けても猶予（3 日）の間は使え、過ぎたら使えない。
	if code, body := l.mePost(t, bob, "/v1/me/orgs/"+team+":leave", nil); code != 204 {
		t.Fatalf("leave: %d %v", code, body)
	}
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if out := check(bobPersonal, bobID); out["allowed"] != true {
		t.Fatalf("bob in grace: %v", out)
	}
	l.advance(72*time.Hour + time.Second)
	_, owner = l.operator(t, "root2@example.com", role.RealmOwner) // 運営者のセッションは時間で切れる
	if out := check(bobPersonal, bobID); out["allowed"] != false || out["reason"] != entitlements.ReasonNotInPlan {
		t.Fatalf("bob after grace: %v", out)
	}
	// 見直しは、残ったメンバーの利用権をそのままにする。
	if err := f.sweepBenefits(ctx, l.a.deps.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	if out := check(alicePersonal, aliceID); out["allowed"] != true {
		t.Fatalf("alice after sweep: %v", out)
	}
	// 規則を終えたら、規則の利用権を今終える。
	code, ended := l.adminDo(t, "POST", owner, "/v1/admin/benefit-rules/"+r["id"].(string)+":end", nil)
	if code != 200 || ended["ended_at"] == nil {
		t.Fatalf("end: %d %v", code, ended)
	}
	if out := check(alicePersonal, aliceID); out["allowed"] != false {
		t.Fatalf("alice after end: %v", out)
	}
	for _, typ := range []string{"benefit_rule.created", "benefit_rule.ended"} {
		if len(l.auditOf(t, typ)) != 1 {
			t.Errorf("audit %s", typ)
		}
	}
	// 2 回目の終わりは何もしない（監査ログも増えない）。
	if code, _ := l.adminDo(t, "POST", owner, "/v1/admin/benefit-rules/"+r["id"].(string)+":end", nil); code != 200 || len(l.auditOf(t, "benefit_rule.ended")) != 1 {
		t.Fatalf("end twice: %d", code)
	}
}

// 未払いの一時停止は、連携先の日数（設定）だけ続いたら終わり、監査ログに理由 unpaid で残る（ADR 0131 の実装 5）。
func TestUnpaidSuspensionExpires(t *testing.T) {
	binary := []feature.Feature{{Name: feature.Org, DataVersion: 1}, entitlements.Feature}
	l := newLoginEnvDeps(t, func(c *config.Config) {
		c.Features = &[]string{feature.Org, feature.Entitlements}
		c.Entitlements.Services = map[string]config.EntitlementsTiming{"app": {UnpaidSuspension: config.Duration(3 * 24 * time.Hour),
			StaleIfError: config.Duration(time.Hour)}}
	}, binary, func(d *Deps) { d.Entitlements = entmemory.New() })
	ctx := context.Background()
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Team",
		"features": []string{"app.use"}, "org_kinds": []string{"shared"}, "seat_mode": "all_members"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": team, "plan_id": p["id"], "source": "subscription"})
	if code != 201 {
		t.Fatalf("grant: %d %v", code, e)
	}
	entID := e["id"].(string)
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements:check", map[string]any{"org_id": team, "user_id": "usr_x", "feature": "app.use"}); code != 200 ||
		out["stale_if_error"] != float64(3600) {
		t.Fatalf("check: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements/"+entID+":suspend", map[string]any{"reason": "unpaid"}); code != 200 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	l.advance(3*24*time.Hour - time.Second)
	if err := l.a.entFollow.expire(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.a.entitlements.Entitlement(ctx, l.a.realm.ID, entID); got.Status != entitlements.StatusSuspended {
		t.Fatalf("before the deadline: %+v", got)
	}
	l.advance(time.Second)
	if err := l.a.entFollow.expire(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.a.entitlements.Entitlement(ctx, l.a.realm.ID, entID); got.Status != entitlements.StatusEnded {
		t.Fatalf("after the deadline: %+v", got)
	}
	if ev := l.lastAudit(t, "entitlement.ended"); ev.Details["reason"] != "unpaid" || ev.Actor.ID != "entitlements" {
		t.Fatalf("audit: %+v", ev)
	}
}
