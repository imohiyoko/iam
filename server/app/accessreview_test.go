package app

import (
	"fmt"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/feature"
)

// reviewOrg は、owner と、招待できるロールを持つ sam（直接の付与と Group の両方）がいる Org。
type reviewOrg struct {
	*loginEnv
	t                                  *testing.T
	base, owner, sam, samID            string
	roleID, binding, group, groupBound string
}

func newReviewOrg(t *testing.T, l *loginEnv, name, domain string) reviewOrg {
	t.Helper()
	o := reviewOrg{loginEnv: l, t: t}
	_, o.owner = l.login(t, "boss@"+domain)
	org := l.sharedOrg(t, o.owner, name)
	o.base = "/v1/me/orgs/" + org
	l.join(t, o.owner, org, "sam@"+domain, "member")
	_, o.sam = l.login(t, "sam@"+domain)
	o.samID = l.userID(t, "sam@"+domain)
	o.roleID = o.must(201, "POST", "/roles", map[string]any{"name": "inviter", "permissions": []string{role.PermOrgInvite}})["id"].(string)
	o.binding = o.bind("user", o.samID)
	o.group = o.must(201, "POST", "/groups", map[string]any{"name": name + " temps"})["id"].(string)
	o.groupBound = o.bind("group", o.group)
	o.addMember()
	return o
}

func (o reviewOrg) bind(typ, principal string) string {
	o.t.Helper()
	return o.must(201, "POST", "/role-bindings", map[string]any{"role": o.roleID, "principal_type": typ, "principal_id": principal})["id"].(string)
}

func (o reviewOrg) addMember() {
	o.t.Helper()
	o.must(204, "POST", "/groups/"+o.group+"/members", map[string]any{"principal_type": "user", "principal_id": o.samID})
}

func (o reviewOrg) do(cookie, method, path string, body any) (int, map[string]any) {
	o.t.Helper()
	return o.meDo(o.t, method, cookie, o.base+path, body)
}

func (o reviewOrg) must(want int, method, path string, body any) map[string]any {
	o.t.Helper()
	code, out := o.do(o.owner, method, path, body)
	if code != want {
		o.t.Fatalf("%s %s: %d %v, want %d", method, path, code, out, want)
	}
	return out
}

func (o reviewOrg) fails(want int, reason, method, path string, body any) {
	o.t.Helper()
	if out := o.must(want, method, path, body); out["error"] != reason {
		o.t.Fatalf("%s %s: %v, want %s", method, path, out, reason)
	}
}

// start は棚卸しを始め、そのパスを返す。
func (o reviewOrg) start(unreviewed string) string {
	o.t.Helper()
	out := o.must(201, "POST", "/access-reviews", map[string]any{"name": "Q1", "due_at": o.a.deps.Clock.Now().Add(time.Hour), "unreviewed": unreviewed})
	return "/access-reviews/" + out["id"].(string)
}

// items は項目を「種類/対象の ID」から番号と状態にする。
func (o reviewOrg) items(review string) map[string]struct {
	n     int
	state string
} {
	o.t.Helper()
	out := map[string]struct {
		n     int
		state string
	}{}
	for _, x := range o.must(200, "GET", review+"/items", nil)["items"].([]any) {
		i := x.(map[string]any)
		ref := i["binding_id"]
		if ref == nil {
			ref = i["group_id"]
		}
		out[fmt.Sprint(ref)] = struct {
			n     int
			state string
		}{int(i["number"].(float64)), i["state"].(string)}
	}
	return out
}

func (o reviewOrg) canInvite(email string) bool {
	o.t.Helper()
	code, _ := o.do(o.sam, "POST", "/invitations", map[string]string{"email": email, "role": "member"})
	return code == 201
}

func (o reviewOrg) fire() {
	o.t.Helper()
	if _, err := o.a.scheduler.Fire(o.t.Context()); err != nil {
		o.t.Fatal(err)
	}
}

// 見直して外した付与はすぐに効かなくなり、残すとしたものは残る。すべて見直せば終えられ、記録が残る（ADR 0139）。
func TestAccessReviewDecisions(t *testing.T) {
	l := allFeaturesEnv(t)
	o := newReviewOrg(t, l, "Acme", "acme.example")
	for _, p := range []struct {
		body   map[string]any
		reason string
	}{
		{map[string]any{"name": "x", "due_at": l.a.deps.Clock.Now(), "unreviewed": "keep"}, "invalid_due_at"},
		{map[string]any{"name": "x", "due_at": l.a.deps.Clock.Now().Add(367 * 24 * time.Hour), "unreviewed": "keep"}, "invalid_due_at"},
		{map[string]any{"name": "x", "due_at": l.a.deps.Clock.Now().Add(time.Hour), "unreviewed": "maybe"}, "invalid_unreviewed"},
		{map[string]any{"name": " ", "due_at": l.a.deps.Clock.Now().Add(time.Hour), "unreviewed": "keep"}, "invalid_name"},
	} {
		o.fails(400, p.reason, "POST", "/access-reviews", p.body)
	}
	rv := o.start("keep")
	o.fails(409, "review_open", "POST", "/access-reviews", map[string]any{"name": "again", "due_at": l.a.deps.Clock.Now().Add(time.Hour), "unreviewed": "keep"})

	// 管理者でない人には見えず、決められない。
	for _, r := range [][2]string{{"GET", ""}, {"GET", "/items"}, {"POST", "/items:decide"}, {"POST", ":complete"}, {"POST", ":cancel"}} {
		var body any
		if r[1] == "/items:decide" {
			body = map[string]any{"items": []int{1}, "decision": "remove"}
		}
		if code, out := o.do(o.sam, r[0], rv+r[1], body); code != 403 {
			t.Fatalf("member %s %s: %d %v", r[0], r[1], code, out)
		}
	}
	is := o.items(rv)
	if len(is) != 3 {
		t.Fatalf("items = %v", is)
	}
	decide := func(want int, reason, decision string, ns ...int) {
		t.Helper()
		out := o.must(want, "POST", rv+"/items:decide", map[string]any{"items": ns, "decision": decision, "comment": "checked with the lead"})
		if reason != "" && out["error"] != reason {
			t.Fatalf("decide = %v, want %s", out, reason)
		}
	}
	decide(400, "invalid_decision", "keep")
	decide(400, "invalid_decision", "drop", 1)
	// 1つでも無ければ、全体を断って何も変えない。
	decide(404, "not_found", "remove", is[o.binding].n, 99)
	if !o.canInvite("a@example.com") || o.items(rv)[o.binding].state != "pending" {
		t.Fatal("a rejected decision changed something")
	}
	o.fails(409, "items_pending", "POST", rv+":complete", nil)
	decide(200, "", "keep", is[o.binding].n, is[o.groupBound].n)
	decide(200, "", "remove", is[o.group].n)
	if ms := o.must(200, "GET", "/groups/"+o.group+"/members", nil)["members"].([]any); len(ms) != 0 {
		t.Fatalf("members = %v", ms)
	}
	// 残すとした項目は見直し直せる。外したものは戻せない。
	decide(200, "", "remove", is[o.binding].n)
	decide(409, "item_decided", "keep", is[o.binding].n)
	if o.canInvite("b@example.com") {
		t.Fatal("removed access still works")
	}
	out := o.must(200, "POST", rv+":complete", nil)
	if out["status"] != "completed" || fmt.Sprint(out["items"]) != "map[kept:1 removed:2]" {
		t.Fatalf("complete = %v", out)
	}
	decide(409, "review_closed", "remove", is[o.groupBound].n)
	o.fails(409, "review_closed", "POST", rv+":cancel", nil)
	if n := len(o.must(200, "GET", rv+"/items?state=removed", nil)["items"].([]any)); n != 2 {
		t.Fatalf("removed items = %d", n)
	}
	o.fails(400, "invalid_request", "GET", rv+"/items?state=nope", nil)
	page := o.must(200, "GET", rv+"/items?limit=2", nil)
	if len(page["items"].([]any)) != 2 || page["next_cursor"] != float64(2) {
		t.Fatalf("page = %v", page)
	}
	if page = o.must(200, "GET", rv+"/items?limit=2&after=2", nil); len(page["items"].([]any)) != 1 || page["next_cursor"] != nil {
		t.Fatalf("last page = %v", page)
	}

	// 期限の後始末は、先に閉じた棚卸しに触れない。
	l.advance(time.Hour)
	o.fire()
	seen := map[string]int{}
	for _, e := range l.auditTypes(t) {
		if e.Details["review_id"] == nil {
			continue
		}
		seen[e.Type]++
		if e.Details["comment"] != nil {
			t.Fatalf("comment in the audit log: %v", e.Details)
		}
		if e.OrgID == "" {
			t.Fatalf("%s has no org", e.Type)
		}
	}
	if fmt.Sprint(seen) != "map[access_review.closed:1 access_review.item_reviewed:4 access_review.started:1 group.member_removed:1 role.revoked:1]" {
		t.Fatalf("audit = %v", seen)
	}
}

// ほかの Org の付与と所属は棚卸しに出ず、ほかの Org の棚卸しは見えず、決められない。
func TestAccessReviewIsolation(t *testing.T) {
	l := allFeaturesEnv(t)
	a, b := newReviewOrg(t, l, "Acme", "acme.example"), newReviewOrg(t, l, "Beta", "beta.example")
	// realm の範囲の付与（運営者のロール）も出ない。
	l.operator(t, "root@example.com", role.RealmOwner)
	rv := a.start("remove")
	is := a.items(rv)
	if len(is) != 3 {
		t.Fatalf("items = %v", is)
	}
	for _, id := range []string{a.binding, a.groupBound, a.group} {
		if _, ok := is[id]; !ok {
			t.Fatalf("%s is missing: %v", id, is)
		}
	}
	for _, id := range []string{b.binding, b.groupBound, b.group} {
		if _, ok := is[id]; ok {
			t.Fatalf("another org's %s is in the review: %v", id, is)
		}
	}
	// Beta の owner は、自分の Org のパスでも Acme のパスでも届かない。
	for _, base := range []string{a.base, b.base} {
		for _, r := range [][2]string{{"GET", rv}, {"GET", rv + "/items"}, {"POST", rv + ":cancel"}, {"POST", rv + ":complete"}} {
			if code, out := l.meDo(t, r[0], b.owner, base+r[1], nil); code != 404 {
				t.Fatalf("%s %s from another org: %d %v", r[0], base+r[1], code, out)
			}
		}
		if code, out := l.meDo(t, "POST", b.owner, base+rv+"/items:decide", map[string]any{"items": []int{1}, "decision": "remove"}); code != 404 {
			t.Fatalf("decide from another org: %d %v", code, out)
		}
	}
	if rs := b.must(200, "GET", "/access-reviews", nil)["reviews"].([]any); len(rs) != 0 {
		t.Fatalf("reviews of Beta = %v", rs)
	}
	// 期限で外すのも Acme のものだけ。Beta は自分の棚卸しを並べて開ける。
	b.start("keep")
	l.advance(time.Hour)
	a.fire()
	if a.canInvite("a@example.com") || !b.canInvite("b@example.com") {
		t.Fatal("the deadline removed the wrong org's access")
	}
	if got := b.items("/access-reviews/" + b.must(200, "GET", "/access-reviews", nil)["reviews"].([]any)[0].(map[string]any)["id"].(string)); got[b.binding].state != "unreviewed_kept" {
		t.Fatalf("beta items = %v", got)
	}
}

// 期限が来ると、見直していない項目だけを選んだとおりに片付ける。無くなっていたものと、付け直された所属には触れない。
func TestAccessReviewDeadline(t *testing.T) {
	l := allFeaturesEnv(t)
	o := newReviewOrg(t, l, "Acme", "acme.example")
	extra := o.bind("user", l.userID(t, "boss@acme.example"))
	rv := o.start("remove")
	is := o.items(rv)
	o.must(200, "POST", rv+"/items:decide", map[string]any{"items": []int{is[extra].n}, "decision": "keep"})
	o.must(204, "POST", "/role-bindings/"+o.binding+":delete", nil)
	l.advance(time.Minute)
	o.must(204, "POST", "/groups/"+o.group+"/members:remove", map[string]any{"principal_type": "user", "principal_id": o.samID})
	o.addMember()
	later := o.bind("user", o.samID) // 始めた後の付与は対象にならない

	l.advance(59 * time.Minute)
	// 後始末が遅れても、期限の後は見直せない。
	o.fails(409, "review_closed", "POST", rv+"/items:decide", map[string]any{"items": []int{is[o.groupBound].n}, "decision": "keep"})
	o.fire()
	out := o.must(200, "GET", rv, nil)
	if out["status"] != "expired" || out["closed_at"] == nil || fmt.Sprint(out["items"]) != "map[gone:2 kept:1 unreviewed_removed:1]" {
		t.Fatalf("review = %v", out)
	}
	left := map[any]bool{}
	for _, b := range o.must(200, "GET", "/role-bindings", nil)["bindings"].([]any) {
		left[b.(map[string]any)["id"]] = true
	}
	if len(left) != 2 || !left[extra] || !left[later] {
		t.Fatalf("bindings = %v", left)
	}
	if ms := o.must(200, "GET", "/groups/"+o.group+"/members", nil)["members"].([]any); len(ms) != 1 {
		t.Fatalf("members = %v", ms)
	}
	closed := 0
	for _, e := range l.auditTypes(t) {
		if e.Type == "access_review.closed" {
			closed++
			if e.Actor.Type != "system" || e.OrgID == "" || e.Details["status"] != "expired" {
				t.Fatalf("closed = %+v", e)
			}
		}
		if e.Details["self_review"] == true && e.Details["binding_id"] != extra {
			t.Fatalf("self review = %+v", e)
		}
	}
	if closed != 1 {
		t.Fatalf("closed events = %d", closed)
	}
	o.start("keep") // 閉じたので次を始められる
}

// 棚卸しで、1件ずつなら外せない付与を外せない。外す付与の権限を持たない人は、期限で外す棚卸しも始められない。
func TestAccessReviewNeedsHeldPermissions(t *testing.T) {
	l := allFeaturesEnv(t)
	o := newReviewOrg(t, l, "Acme", "acme.example")
	settings := o.must(201, "POST", "/roles", map[string]any{"name": "settings", "permissions": []string{role.PermOrgSettings}})["id"].(string)
	strong := o.must(201, "POST", "/role-bindings", map[string]any{"role": settings, "principal_type": "user", "principal_id": o.samID})["id"].(string)
	l.join(t, o.owner, o.base[len("/v1/me/orgs/"):], "adm@acme.example", "admin")
	_, admin := l.login(t, "adm@acme.example") // org:settings を持たない
	in := map[string]any{"name": "Q1", "due_at": l.a.deps.Clock.Now().Add(time.Hour), "unreviewed": "remove"}
	if code, out := o.do(admin, "POST", "/access-reviews", in); code != 403 {
		t.Fatalf("start with remove: %d %v", code, out)
	}
	in["unreviewed"] = "keep"
	code, out := o.do(admin, "POST", "/access-reviews", in)
	if code != 201 {
		t.Fatalf("start with keep: %d %v", code, out)
	}
	rv := "/access-reviews/" + out["id"].(string)
	is := o.items(rv)
	if code, out := o.do(admin, "POST", rv+"/items:decide", map[string]any{"items": []int{is[o.binding].n, is[strong].n}, "decision": "remove"}); code != 403 {
		t.Fatalf("remove a stronger binding: %d %v", code, out)
	}
	if o.items(rv)[o.binding].state != "pending" || !o.canInvite("a@example.com") {
		t.Fatal("a rejected decision changed something")
	}
	if code, out := o.do(admin, "POST", rv+"/items:decide", map[string]any{"items": []int{is[o.binding].n}, "decision": "remove"}); code != 200 {
		t.Fatalf("remove: %d %v", code, out)
	}
	// org:roles だけの人は、所属を見られないので棚卸しを扱えない。
	roles := o.must(201, "POST", "/roles", map[string]any{"name": "roles only", "permissions": []string{role.PermOrgRoles}})["id"].(string)
	o.must(201, "POST", "/role-bindings", map[string]any{"role": roles, "principal_type": "user", "principal_id": o.samID})
	if code, out := o.do(o.sam, "GET", rv+"/items", nil); code != 403 {
		t.Fatalf("items with org:roles only: %d %v", code, out)
	}
}

// 無効化で棚卸しの記録だけを消し、付与と所属は残す。Org を削除すると、その Org の記録だけが消える。
func TestAccessReviewCleanup(t *testing.T) {
	l := allFeaturesEnv(t)
	o := newReviewOrg(t, l, "Acme", "acme.example")
	b := newReviewOrg(t, l, "Beta", "beta.example")
	b.start("remove")
	_, admin := l.operator(t, "admin@example.com", role.RealmAdmin)
	if code, out := l.admin(t, "/v1/admin/orgs/"+b.base[len("/v1/me/orgs/"):]+":delete", admin, map[string]bool{"immediate": true}); code != 200 {
		t.Fatalf("delete org: %d %v", code, out)
	}
	o.start("remove")
	disableWithData(t, l, feature.AccessReview, 4)
	if code, _ := o.do(o.owner, "GET", "/access-reviews", nil); code != 404 {
		t.Fatalf("list after disable: %d", code)
	}
	l.advance(time.Hour)
	o.fire()
	if !o.canInvite("a@example.com") {
		t.Fatal("disabling the feature removed access")
	}
}
