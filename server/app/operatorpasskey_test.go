package app

import (
	"testing"

	"github.com/imohiyoko/iam/authn/method/passkey/passkeytest"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
)

// 運営者の操作には、この iam に登録した passkey での認証が要る（ADR 0152）。リンク・メールのコード・外部 IdP だけの
// セッションでは管理 API を使えず、運営者の権限を含む PAT も作れない。
func TestOperatorRequiresPasskey(t *testing.T) {
	l := newLoginEnvWith(t, func(c *config.Config) {
		c.Server.PublicURL = passkeyOrigin
		c.Passkey.Origins = []string{passkeyOrigin}
		c.Security.Operator.RequirePasskey = true
		names := []string{feature.PersonalAccessTokens}
		for _, f := range feature.Registered() {
			if f.DefaultEnabled {
				names = append(names, f.Name)
			}
		}
		c.Features = &names
	}, feature.Registered())
	if !config.Default().Security.Operator.RequirePasskey {
		t.Fatal("require_passkey must be on by default")
	}
	_, link := l.operator(t, "root@example.com", role.RealmOwner)
	_, mail := l.login(t, "root@example.com")
	if code, out := l.adminDo(t, "GET", link, "/v1/admin/users?limit=1", nil); code != 401 || out["error"] != "passkey_required" {
		t.Fatalf("admin API with a link session: %d %v", code, out)
	}
	pat := map[string]any{"name": "ops", "scopes": []string{"users:read"}}
	if code, out := l.bearerDo(t, "POST", link, "/v1/me/personal-access-tokens", pat); code != 401 || out["error"] != "passkey_required" {
		t.Fatalf("operator PAT from a link session: %d %v", code, out)
	}

	// passkey を登録し、それでログインし直すと使える。
	a := passkeytest.New(passkeyOrigin)
	if code, out := l.registerPasskey(t, link, a, "key"); code != 201 && code != 200 {
		t.Fatalf("register passkey: %d %v", code, out)
	}
	code, out, strong := l.passkeyLogin(t, a)
	if code != 200 || strong == "" {
		t.Fatalf("passkey login: %d %v", code, out)
	}
	if code, out := l.adminDo(t, "GET", strong, "/v1/admin/users?limit=1", nil); code != 200 {
		t.Fatalf("admin API with a passkey session: %d %v", code, out)
	}
	if code, out := l.bearerDo(t, "POST", strong, "/v1/me/personal-access-tokens", pat); code != 201 {
		t.Fatalf("operator PAT from a passkey session: %d %v", code, out)
	}
	// 運営者の権限を含まない PAT は、今までどおりどのセッションでも作れる。
	if code, out := l.bearerDo(t, "POST", link, "/v1/me/personal-access-tokens", map[string]any{"name": "me", "scopes": []string{"org:invite"}}); code != 201 || out["token"] == nil {
		t.Fatalf("non-operator PAT: %d %v", code, out)
	}

	// 上流の IdP やメールのコードのセッションでは、運営者は passkey を足せない（足した passkey で管理 API に届く道を塞ぐ）。
	if code, out := l.mePost(t, mail, "/v1/me/passkeys:start", nil); code != 401 || out["error"] != "passkey_required" {
		t.Fatalf("operator registers a passkey from an email-code session: %d %v", code, out)
	}
	if code, out := l.mePost(t, mail, "/v1/me/credentials/passkey:enroll-begin", map[string]any{}); code != 401 || out["error"] != "passkey_required" {
		t.Fatalf("operator enrolls a passkey on the generic path from an email-code session: %d %v", code, out)
	}
	// 今の passkey のセッションなら2つ目を足せる。運営者でない人はどのセッションでも足せる。
	if code, out := l.registerPasskey(t, strong, passkeytest.New(passkeyOrigin), "spare"); code != 201 && code != 200 {
		t.Fatalf("operator adds a passkey from a passkey session: %d %v", code, out)
	}
	_, pat2 := l.login(t, "pat@example.com")
	if code, out := l.registerPasskey(t, pat2, passkeytest.New(passkeyOrigin), "key"); code != 201 && code != 200 {
		t.Fatalf("non-operator registers a passkey: %d %v", code, out)
	}
}
