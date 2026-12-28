package app

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/feature"
)

// 規約の版と本人の同意の記録（ADR 0158）。

func termsInput(version string, edit func(map[string]any)) map[string]any {
	in := map[string]any{"document": "terms_of_service", "version": version, "title": "利用規約", "url": "https://example.com/terms/" + version}
	if edit != nil {
		edit(in)
	}
	return in
}

// object は応答の配列 key の i 番目。
func object(t *testing.T, out map[string]any, key string, n, i int) map[string]any {
	t.Helper()
	xs, _ := out[key].([]any)
	if len(xs) != n {
		t.Fatalf("%s: %d items, want %d: %v", key, len(xs), n, out)
	}
	return xs[i].(map[string]any)
}

func TestTerms(t *testing.T) {
	l := newProtectEnv(t, []string{feature.Terms}, nil, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, support := l.operator(t, "support@example.com", role.RealmSupport)
	advance := l.e.deps.Clock.(interface{ Advance(time.Duration) }).Advance
	create := func(body map[string]any) (int, map[string]any) {
		t.Helper()
		return l.admin(t, "/v1/admin/terms-versions", owner, body)
	}

	// 登録には terms:manage が要る（support は持たない）。
	if code, _ := l.admin(t, "/v1/admin/terms-versions", support, termsInput("1", nil)); code != 403 {
		t.Fatalf("create by support: %d", code)
	}
	for name, edit := range map[string]func(map[string]any){
		"document":      func(m map[string]any) { m["document"] = "Terms" },
		"empty version": func(m map[string]any) { m["version"] = " " },
		"control":       func(m map[string]any) { m["title"] = "a\nb" },
		"long title":    func(m map[string]any) { m["title"] = strings.Repeat("あ", 201) },
		"http":          func(m map[string]any) { m["url"] = "http://example.com/" },
		"javascript":    func(m map[string]any) { m["url"] = "javascript:alert(1)" },
		"userinfo":      func(m map[string]any) { m["url"] = "https://a:b@example.com/" },
		"no host":       func(m map[string]any) { m["url"] = "https:///x" },
		"sha256":        func(m map[string]any) { m["sha256"] = "abc" },
	} {
		if code, out := create(termsInput("1", edit)); code != 400 || out["error"] != "invalid_terms" {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	hash := strings.Repeat("AB", 32)
	code, v1 := create(termsInput("2026-01", func(m map[string]any) { m["sha256"] = hash }))
	if code != 201 || v1["current"] != true || v1["sha256"] != strings.ToLower(hash) {
		t.Fatalf("create: %d %v", code, v1)
	}
	if code, out := create(termsInput("2026-01", nil)); code != 409 || out["error"] != "terms_version_exists" {
		t.Fatalf("duplicate: %d %v", code, out)
	}
	effective := l.e.deps.Clock.Now().Add(2 * time.Minute)
	code, v2 := create(termsInput("2026-02", func(m map[string]any) { m["effective_at"] = effective.Format(time.RFC3339) }))
	if code != 201 || v2["current"] != false {
		t.Fatalf("create upcoming: %d %v", code, v2)
	}

	// 本人：今の版だけが見え、まだ同意していない。ログインは止めない。
	_, cookie := l.login(t, "pat@example.com")
	pat := l.userID(t, "pat@example.com")
	mine := func() map[string]any {
		t.Helper()
		code, out := l.meDo(t, "GET", cookie, "/v1/me/terms", nil)
		if code != 200 {
			t.Fatalf("my terms: %d %v", code, out)
		}
		return out
	}
	accept := func(v map[string]any) (int, map[string]any) {
		t.Helper()
		return l.meDo(t, "POST", cookie, "/v1/me/terms/"+v["id"].(string)+":accept", nil)
	}
	if d := object(t, mine(), "documents", 1, 0); d["id"] != v1["id"] || d["accepted_at"] != nil || d["url"] != v1["url"] {
		t.Fatalf("before accept: %v", d)
	}
	if code, out := accept(v2); code != 409 || out["error"] != "terms_not_current" {
		t.Fatalf("accept upcoming: %d %v", code, out)
	}
	if code, _ := accept(map[string]any{"id": "trm_nope"}); code != 404 {
		t.Fatalf("accept unknown: %d", code)
	}
	code, first := accept(v1)
	if code != 200 || first["version"] != "2026-01" || first["accepted_at"] == nil {
		t.Fatalf("accept: %d %v", code, first)
	}
	// もう一度送っても、最初の記録のまま。
	advance(time.Minute)
	if code, again := accept(v1); code != 200 || again["accepted_at"] != first["accepted_at"] {
		t.Fatalf("accept again: %d %v", code, again)
	}

	// 次の版が効き始めると、また未同意になる。前の同意は残る。
	advance(2 * time.Minute)
	out := mine()
	if d := object(t, out, "documents", 1, 0); d["id"] != v2["id"] || d["accepted_at"] != nil {
		t.Fatalf("after the new version: %v", d)
	}
	if a := object(t, out, "acceptances", 1, 0); a["id"] != v1["id"] || a["accepted_at"] != first["accepted_at"] {
		t.Fatalf("history: %v", a)
	}
	if code, _ := accept(v2); code != 200 {
		t.Fatalf("accept v2: %d", code)
	}

	// 運営者と連携先は users:read で、だれが何に同意したかを読む。
	_, support = l.operator(t, "support2@example.com", role.RealmSupport)
	code, out = l.adminDo(t, "GET", support, "/v1/admin/users/"+pat+"/terms", nil)
	if code != 200 || object(t, out, "documents", 1, 0)["accepted_at"] == nil || object(t, out, "acceptances", 2, 1)["version"] != "2026-02" {
		t.Fatalf("user terms: %d %v", code, out)
	}
	if code, _ := l.adminDo(t, "GET", support, "/v1/admin/terms-versions", nil); code != 403 {
		t.Fatalf("list by support: %d", code)
	}
	if code, _ := l.adminDo(t, "GET", owner, "/v1/admin/users/usr_nope/terms", nil); code != 404 {
		t.Fatalf("unknown user: %d", code)
	}

	// 取り下げると前の版に戻る。同意の記録は残り、取り下げた版には新しく同意できない。
	for range 2 {
		if code, out := l.adminDo(t, "POST", owner, "/v1/admin/terms-versions/"+v2["id"].(string)+":retire", nil); code != 200 || out["retired_at"] == nil {
			t.Fatalf("retire: %d %v", code, out)
		}
	}
	out = mine()
	if d := object(t, out, "documents", 1, 0); d["id"] != v1["id"] || d["accepted_at"] != first["accepted_at"] {
		t.Fatalf("after retire: %v", d)
	}
	object(t, out, "acceptances", 2, 0)
	_, sam := l.login(t, "sam@example.com")
	if code, out := l.meDo(t, "POST", sam, "/v1/me/terms/"+v2["id"].(string)+":accept", nil); code != 409 {
		t.Fatalf("accept retired: %d %v", code, out)
	}
	if _, out := l.meDo(t, "GET", sam, "/v1/me/terms", nil); len(out["acceptances"].([]any)) != 0 {
		t.Fatalf("other user's history: %v", out)
	}
	if code, _ := l.meDo(t, "GET", "", "/v1/me/terms", nil); code != 401 {
		t.Fatalf("anonymous: %d", code)
	}

	// 監査ログ：同意は版ごとに1回だけ残り、文面のハッシュを持つ。
	n := map[string]int{}
	for _, ev := range l.auditTypes(t) {
		n[ev.Type]++
		if ev.Type == "terms.accepted" && ev.Actor.ID != pat {
			t.Errorf("actor: %+v", ev.Actor)
		}
		if ev.Type == "terms.accepted" && ev.Details["version"] == "2026-01" && ev.Details["sha256"] != strings.ToLower(hash) {
			t.Errorf("details: %v", ev.Details)
		}
	}
	if n["terms.accepted"] != 2 || n["terms.version_created"] != 2 || n["terms.version_retired"] != 1 {
		t.Fatalf("audit: %v", n)
	}
}

func TestTermsOff(t *testing.T) {
	l := newProtectEnv(t, nil, nil, nil)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, cookie := l.login(t, "pat@example.com")
	if code, _ := l.meDo(t, "GET", cookie, "/v1/me/terms", nil); code != 404 {
		t.Errorf("get: %d", code)
	}
	if code, _ := l.meDo(t, "POST", cookie, "/v1/me/terms/trm_x:accept", nil); code != 404 {
		t.Errorf("accept: %d", code)
	}
	if code, out := l.adminDo(t, "GET", owner, "/v1/admin/terms-versions", nil); code != 404 || out["error"] != "terms_disabled" {
		t.Errorf("admin: %d %v", code, out)
	}
}

// 本人の画面は、履歴か規約のどちらかが動いていれば配る。
func TestAccountUIWithTermsOnly(t *testing.T) {
	l := newProtectEnv(t, []string{feature.Terms}, nil, nil)
	if w := l.do(t, l.a.PublicHandler(), "GET", "/account/", nil); w.Code == http.StatusNotFound {
		t.Fatal("GET /account/: 404")
	}
}

// 統合元の同意は統合先に移り、もう一度求めない。無効化は版と同意を片付けて完了する。
func TestTermsMergeAndDisable(t *testing.T) {
	l := allFeaturesEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	code, v := l.admin(t, "/v1/admin/terms-versions", owner, termsInput("1", nil))
	if code != 201 {
		t.Fatalf("create: %d %v", code, v)
	}
	_, bob := l.login(t, "bob@example.com")
	code, first := l.mePost(t, bob, "/v1/me/terms/"+v["id"].(string)+":accept", nil)
	if code != 200 {
		t.Fatalf("accept: %d %v", code, first)
	}
	_, alice := l.login(t, "alice@example.com")
	if code, out := l.mePost(t, alice, "/v1/me/merges", map[string]string{"token": l.mergeToken(t, bob)}); code != 200 {
		t.Fatalf("merge: %d %v", code, out)
	}
	_, out := l.meDo(t, "GET", alice, "/v1/me/terms", nil)
	if d := object(t, out, "documents", 1, 0); d["accepted_at"] != first["accepted_at"] {
		t.Fatalf("after merge: %v", d)
	}
	disableWithData(t, l, feature.Terms, 2)
}
