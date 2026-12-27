package app

import (
	"context"
	"testing"
	"time"

	entmemory "github.com/imohiyoko/iam/adapters/entitlements/memory"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// seatEntitlement はシートを割り当てるプランで Org に利用権を付け、その ID を返す。
func (l *loginEnv) seatEntitlement(t *testing.T, owner, orgID string, seats int) string {
	t.Helper()
	code, p := l.adminDo(t, "POST", owner, "/v1/admin/entitlement-plans", map[string]any{"service": "app", "name": "Team",
		"features": []string{"app.use"}, "org_kinds": []string{"shared"}, "seat_mode": "assigned"})
	if code != 201 {
		t.Fatalf("plan: %d %v", code, p)
	}
	code, e := l.adminDo(t, "POST", owner, "/v1/admin/entitlements", map[string]any{"org_id": orgID, "plan_id": p["id"], "seats": seats, "source": "subscription"})
	if code != 201 {
		t.Fatalf("grant: %d %v", code, e)
	}
	return e["id"].(string)
}

func (l *loginEnv) assignSeat(t *testing.T, owner, entID, userID string) {
	t.Helper()
	if code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements/"+entID+"/seat-assignments", map[string]any{"user_id": userID}); code != 201 {
		t.Fatalf("assign %s: %d %v", userID, code, out)
	}
}

// openSeatsOf は利用権の外していないシートの持ち主を返す。
func (l *loginEnv) openSeatsOf(t *testing.T, entID string) map[string]entitlements.SeatAssignment {
	t.Helper()
	seats, err := l.a.entitlements.Seats(context.Background(), l.a.realm.ID, entID)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]entitlements.SeatAssignment{}
	for _, a := range seats {
		if a.EndsAt == nil {
			out[a.UserID] = a
		}
	}
	return out
}

// 有効期間が終わった Membership のシートは、見直しで空く（出来事の無い変化。ADR 0131）。
func TestSeatsFollowMembershipValidity(t *testing.T) {
	l := entitlementsEnv(t)
	ctx := context.Background()
	f := l.a.entFollow
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	l.joinOrg(t, alice, team, "bob@example.com")
	aliceID, bobID := l.userID(t, "alice@example.com"), l.userID(t, "bob@example.com")
	entID := l.seatEntitlement(t, owner, team, 2)
	l.assignSeat(t, owner, entID, aliceID)
	l.assignSeat(t, owner, entID, bobID)

	// bob の所属は 1 時間後に終わる。
	until := l.a.deps.Clock.Now().Add(time.Hour)
	bobInternal := l.internalUserID(t, bobID)
	if err := l.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		o, err := tx.Orgs().GetByPublicID(ctx, l.a.realm.ID, team)
		if err != nil {
			return err
		}
		m, err := tx.Memberships().GetByUserOrg(ctx, l.a.realm.ID, bobInternal, o.ID)
		if err != nil {
			return err
		}
		m.ValidUntil = &until
		return tx.Memberships().Update(ctx, m)
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	if got := l.openSeatsOf(t, entID); len(got) != 2 {
		t.Fatalf("before the end of validity: %v", got)
	}
	l.advance(time.Hour)
	if err := f.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	got := l.openSeatsOf(t, entID)
	if _, ok := got[bobID]; ok || len(got) != 1 {
		t.Fatalf("after the end of validity: %v", got)
	}
	seats, _ := l.a.entitlements.Seats(ctx, l.a.realm.ID, entID)
	for _, a := range seats {
		if a.UserID == bobID && a.EndReason != entitlements.SeatReleasedMembership {
			t.Fatalf("reason: %v", a)
		}
	}
	rec := l.auditOf(t, "entitlement_seat.released")
	if len(rec) != 1 || rec[0].Details["user_id"] != bobID || rec[0].Actor != entSystemActor {
		t.Fatalf("audit: %v", rec)
	}
	// もう一度見直しても何も変わらない。
	if err := f.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	if len(l.auditOf(t, "entitlement_seat.released")) != 1 || len(l.openSeatsOf(t, entID)) != 1 {
		t.Fatal("second sweep changed seats")
	}
}

// アカウント統合では、統合元のシートを統合先に移す。統合先が既に持っていれば、統合元の分が空く。
func TestSeatsMoveOnMerge(t *testing.T) {
	binary := []feature.Feature{{Name: feature.Org, DataVersion: 1}, {Name: feature.AccountMerge}, entitlements.Feature}
	l := newLoginEnvDeps(t, func(c *config.Config) {
		c.Features = &[]string{feature.Org, feature.AccountMerge, feature.Entitlements}
	}, binary, func(d *Deps) { d.Entitlements = entmemory.New() })
	ctx := context.Background()
	f := l.a.entFollow
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	bob := l.joinOrg(t, alice, team, "bob@example.com")
	dave := l.joinOrg(t, alice, team, "dave@example.com")
	bobID, daveID := l.userID(t, "bob@example.com"), l.userID(t, "dave@example.com")
	entID := l.seatEntitlement(t, owner, team, 3)
	l.assignSeat(t, owner, entID, bobID)
	l.assignSeat(t, owner, entID, daveID)

	// bob を、まだ所属していない carol に統合する。シートは carol に移る。
	_, carol := l.login(t, "carol@example.com")
	carolID := l.userID(t, "carol@example.com")
	if code, out := l.mePost(t, carol, "/v1/me/merges", map[string]string{"token": l.mergeToken(t, bob)}); code != 200 {
		t.Fatalf("merge bob: %d %v", code, out)
	}
	// 統合の出来事を読む前に見直しが走っても、統合元のシートは空けない（統合先に移すため）。
	if err := f.sweepSeats(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.openSeatsOf(t, entID)[bobID]; !ok {
		t.Fatal("sweep released the merged user's seat before the merge event")
	}
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	got := l.openSeatsOf(t, entID)
	if _, ok := got[carolID]; !ok || len(got) != 2 {
		t.Fatalf("after merging bob into carol: %v", got)
	}
	if _, ok := got[bobID]; ok {
		t.Fatalf("bob still has a seat: %v", got)
	}
	// 統合先が使える。
	code, out := l.adminDo(t, "POST", owner, "/v1/admin/entitlements:check", map[string]any{"org_id": team, "user_id": carolID, "feature": "app.use"})
	if code != 200 || out["allowed"] != true {
		t.Fatalf("carol check: %d %v", code, out)
	}

	// dave を carol に統合する。carol は既にシートを持つので、dave の分が空く。
	if code, out := l.mePost(t, carol, "/v1/me/merges", map[string]string{"token": l.mergeToken(t, dave)}); code != 200 {
		t.Fatalf("merge dave: %d %v", code, out)
	}
	if _, err := f.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if got := l.openSeatsOf(t, entID); len(got) != 1 {
		t.Fatalf("after merging dave into carol: %v", got)
	}
	seats, _ := l.a.entitlements.Seats(ctx, l.a.realm.ID, entID)
	for _, a := range seats {
		if (a.UserID == bobID || a.UserID == daveID) && a.EndReason != entitlements.SeatReleasedMerged {
			t.Fatalf("reason: %v", a)
		}
	}
	// 何度届いても同じ。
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
	if s2, _ := l.a.entitlements.Seats(ctx, l.a.realm.ID, entID); len(s2) != len(seats) {
		t.Fatalf("replay changed seats: %v", s2)
	}
}

// 監査ログに書けなかった知らせは残り、次の回に送る。書いた後で消す前に止まっても、二重に書かない（ADR 0131）。
func TestEntitlementNoticesRetry(t *testing.T) {
	l := entitlementsEnv(t)
	ctx := context.Background()
	f := l.a.entFollow
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, alice := l.login(t, "alice@example.com")
	team := l.sharedOrg(t, alice, "Team")
	l.joinOrg(t, alice, team, "bob@example.com")
	aliceID, bobID := l.userID(t, "alice@example.com"), l.userID(t, "bob@example.com")
	entID := l.seatEntitlement(t, owner, team, 2)
	l.assignSeat(t, owner, entID, aliceID)
	l.assignSeat(t, owner, entID, bobID)
	seats := l.openSeatsOf(t, entID)

	// シートを空けた後、監査ログに書く前に止まった：知らせだけが残る。
	if _, _, err := l.a.entitlements.ReleaseStaleSeat(ctx, l.a.realm.ID, seats[bobID].ID); err != nil {
		t.Fatal(err)
	}
	if n := len(l.auditOf(t, "entitlement_seat.released")); n != 0 {
		t.Fatalf("audit before delivery: %d", n)
	}
	if ns, _ := l.a.entitlements.Notices(ctx, 10); len(ns) != 1 {
		t.Fatalf("pending notices: %v", ns)
	}
	if err := f.deliverNotices(ctx); err != nil {
		t.Fatal(err)
	}
	rec := l.auditOf(t, "entitlement_seat.released")
	if len(rec) != 1 || rec[0].Details["user_id"] != bobID || rec[0].OrgID != team || rec[0].Actor != entSystemActor {
		t.Fatalf("audit after delivery: %v", rec)
	}
	if ns, _ := l.a.entitlements.Notices(ctx, 10); len(ns) != 0 {
		t.Fatalf("notices after delivery: %v", ns)
	}

	// 監査ログに書いた後、知らせを消す前に止まった：次の回は同じイベントがあると分かって書かない。
	if _, _, err := l.a.entitlements.ReleaseStaleSeat(ctx, l.a.realm.ID, seats[aliceID].ID); err != nil {
		t.Fatal(err)
	}
	ns, _ := l.a.entitlements.Notices(ctx, 10)
	if len(ns) != 1 {
		t.Fatalf("pending notices: %v", ns)
	}
	if err := f.deliverNotice(ctx, ns[0]); err != nil {
		t.Fatal(err)
	}
	if err := f.deliverNotices(ctx); err != nil {
		t.Fatal(err)
	}
	rec = l.auditOf(t, "entitlement_seat.released")
	want, _ := noticeEventID(ns[0])
	if len(rec) != 2 || rec[1].ID != want {
		t.Fatalf("audit after redelivery: %v", rec)
	}
	if ns, _ := l.a.entitlements.Notices(ctx, 10); len(ns) != 0 {
		t.Fatalf("notices after redelivery: %v", ns)
	}
}
