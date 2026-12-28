package app

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/userimport"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// 他の認証基盤の利用者の取り込み（フィーチャー user_import。ADR 0154）を HTTP で確かめる。

const (
	importedPassword = "correct horse battery staple"
	importedBcrypt   = "$2b$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6"
	importPath       = "/v1/admin/users:import"
)

func newImportEnv(t *testing.T, features ...string) *loginEnv {
	t.Helper()
	return newLoginEnvWith(t, func(c *config.Config) {
		c.Features = &features
		c.Security.Password.Argon2 = config.Argon2{MemoryKiB: 8, Iterations: 1, Parallelism: 1}
	}, feature.Registered())
}

func importBody(us ...map[string]any) map[string]any { return map[string]any{"users": us} }

func importResults(t *testing.T, res map[string]any) []map[string]any {
	t.Helper()
	b, _ := json.Marshal(res["results"])
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestImportUsers(t *testing.T) {
	l := newImportEnv(t, feature.Password, feature.UserImport, feature.Org)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, existing := l.login(t, "taken@example.com")
	user := func(id, email, hash string, more ...any) map[string]any {
		m := map[string]any{"external_id": id, "email": email, "email_verified": true}
		if hash != "" {
			m["password_hash"] = hash
		}
		for i := 0; i < len(more); i += 2 {
			m[more[i].(string)] = more[i+1]
		}
		return m
	}
	status, res := l.admin(t, importPath, owner, importBody(
		user("1", "Alice@Example.com", importedBcrypt),
		user("2", "taken@example.com", importedBcrypt),
		user("3", "bad", importedBcrypt),
		user("4", "unverified@example.com", importedBcrypt, "email_verified", false),
		user("5", "disabled@example.com", importedBcrypt, "disabled", true),
		user("6", "md5@example.com", "5f4dcc3b5aa765d61d8327deb882cf99"),
		user("7", "nopassword@example.com", ""),
		user("8", "alice@example.com", importedBcrypt),
		user(strings.Repeat("x", 256), "long@example.com", ""),
	))
	if status != 200 {
		t.Fatalf("import: %d %v", status, res)
	}
	rs := importResults(t, res)
	want := []string{"", "email_exists", "invalid_email", "email_not_verified", "user_disabled", "password_hash_unsupported", "", "email_exists", "invalid_external_id"}
	if len(rs) != len(want) {
		t.Fatalf("results: %v", rs)
	}
	for i, w := range want {
		code, _ := rs[i]["error"].(string)
		id, _ := rs[i]["user_id"].(string)
		if code != w || (id != "") != (w == "" || w == "email_exists") {
			t.Errorf("result %d = %v, want %q", i, rs[i], w)
		}
	}
	if rs[7]["user_id"] != rs[0]["user_id"] {
		t.Errorf("existing user_id: %v %v", rs[0], rs[7])
	}
	if rs[0]["external_id"] != "1" || rs[8]["external_id"] != nil {
		t.Errorf("external_id: %v %v", rs[0], rs[8])
	}

	// 前のパスワードでログインでき、違うパスワードでは入れない。2 回目は作り直したハッシュで通る。
	if status, _, _ := l.passwordLogin(t, "alice@example.com", "wrong but long enough"); status != 401 {
		t.Fatalf("wrong password: %d", status)
	}
	for i, prefix := range []string{"$2b$", "$argon2id$", "$argon2id$"} {
		if h := l.storedHash(t, rs[0]["user_id"].(string)); !strings.HasPrefix(h, prefix) {
			t.Fatalf("stored hash %d: %.10s", i, h)
		}
		if status, res, _ := l.passwordLogin(t, "alice@example.com", importedPassword); status != 200 || res["user_id"] != rs[0]["user_id"] {
			t.Fatalf("login %d: %d %v", i, status, res)
		}
	}
	// 既にいたユーザー・取り込まなかった人・パスワードの無い人には、そのパスワードで入れない。
	for _, email := range []string{"taken@example.com", "unverified@example.com", "disabled@example.com", "nopassword@example.com"} {
		if status, _, _ := l.passwordLogin(t, email, importedPassword); status != 401 {
			t.Errorf("%s: %d", email, status)
		}
	}
	if status, _ := l.me(t, existing); status != 200 {
		t.Errorf("existing user's session: %d", status)
	}

	// 監査ログに、何を取り込んだかを残し、アドレスとハッシュは監査ログにもアプリのログにも残さない。
	status, events := l.adminGetJSON(t, owner, "/v1/admin/audit-events?type=credential.registered")
	raw, _ := json.Marshal(events)
	log := string(raw) + l.e.logs.String()
	if status != 200 || !strings.Contains(log, `"imported":true`) || !strings.Contains(log, `"hash":"bcrypt"`) {
		t.Errorf("audit log has no import: %d %s", status, log)
	}
	for _, secret := range []string{"alice@example.com", "Alice@Example.com", importedBcrypt[7:], importedPassword} {
		if strings.Contains(log, secret) {
			t.Errorf("audit log contains %q", secret)
		}
	}
}

func (l *loginEnv) storedHash(t *testing.T, publicID string) string {
	t.Helper()
	var hash string
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().GetByPublicID(ctx, l.a.realm.ID, publicID)
		if err != nil {
			return err
		}
		cs, err := tx.Credentials().ListByUser(ctx, l.a.realm.ID, u.ID, "password")
		if err != nil {
			return err
		}
		if len(cs) != 1 {
			t.Fatalf("credentials: %d", len(cs))
		}
		if bytes.Contains(cs[0].Data, []byte("$2b$")) || bytes.Contains(cs[0].Data, []byte("argon2")) {
			t.Error("hash stored in plain text")
		}
		b, err := l.a.pii.Decrypt(ctx, tx.DataKeys(), u.ID, cs[0].Data, "authn.credential.password."+cs[0].ID)
		var d struct{ Hash string }
		_ = json.Unmarshal(b, &d)
		hash = d.Hash
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestImportUsersGuards(t *testing.T) {
	l := newImportEnv(t, feature.Password, feature.UserImport)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	_, support := l.operator(t, "support@example.com", role.RealmSupport)
	one := map[string]any{"email": "a@example.com", "email_verified": true}
	for name, c := range map[string]struct {
		bearer string
		body   any
		status int
		code   string
	}{
		"no token":  {"", importBody(one), 401, "authentication_failed"},
		"no role":   {support, importBody(one), 403, "permission_denied"},
		"empty":     {owner, importBody(), 400, "invalid_request"},
		"too many":  {owner, importBody(slices.Repeat([]map[string]any{one}, userimport.MaxBatch+1)...), 400, "invalid_request"},
		"no verify": {owner, importBody(map[string]any{"email": "a@example.com"}), 200, ""},
	} {
		status, res := l.admin(t, importPath, c.bearer, c.body)
		if status != c.status || (c.code != "" && res["error"] != c.code) {
			t.Errorf("%s: %d %v", name, status, res)
		}
		if c.status == 200 && importResults(t, res)[0]["error"] != "email_not_verified" {
			t.Errorf("%s: %v", name, res)
		}
	}
	// 取り込みを止めても、取り込んだ人はログインできる。API は 404。
	if status, res := l.admin(t, importPath, owner, importBody(map[string]any{"email": "b@example.com", "email_verified": true, "password_hash": importedBcrypt})); status != 200 {
		t.Fatalf("import: %d %v", status, res)
	}
	if _, err := l.restart(t, []string{feature.Password}, feature.Registered()); err != nil {
		t.Fatal(err)
	}
	if status, res := l.admin(t, importPath, owner, importBody(one)); status != 404 || res["error"] != "user_import_disabled" {
		t.Fatalf("disabled: %d %v", status, res)
	}
	if _, err := l.a.ImportUsers(context.Background(), nil); err == nil {
		t.Fatal("CLI import with the feature off")
	}
	if status, _, _ := l.passwordLogin(t, "b@example.com", importedPassword); status != 200 {
		t.Fatalf("login after disabling: %d", status)
	}
}

// 取り込みは運営者の確認（経路 admin）なので、realm が受け入れなければだれも取り込まない。
func TestImportUsersNeedsAdminVerification(t *testing.T) {
	l := newLoginEnvWith(t, func(c *config.Config) {
		c.Features = &[]string{feature.Password, feature.UserImport}
		c.Realm.VerifiedVia = []string{"code"}
	}, feature.Registered())
	if _, err := l.a.ImportUsers(context.Background(), []userimport.Entry{{Email: "a@example.com", EmailVerified: true}}); errCode(err) != "verification_method_disabled" {
		t.Fatalf("import = %v", err)
	}
}
