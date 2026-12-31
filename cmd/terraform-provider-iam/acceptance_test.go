package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/sdk/admin"
)

// 本物の iam（SQLite）と本物の tofu か terraform で、作成から削除までを通す。
// IAM_TEST_TOFU に tofu か terraform のパスがあるときだけ動く。

func goBuild(t *testing.T, dir, out string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", dir, err, b)
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

func post(t *testing.T, url, bearer string, body, out any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		var e bytes.Buffer
		_, _ = e.ReadFrom(resp.Body)
		t.Fatalf("POST %s: %d %s", url, resp.StatusCode, e.String())
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatal(err)
	}
}

// startIAM は iam を動かし、管理 API の URL、運営者のトークン、利用者の ID を返す。
func startIAM(t *testing.T) (url, token, user string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "iam")
	goBuild(t, "../iam", bin)
	pub, adm := freeAddr(t), freeAddr(t)
	cfg := filepath.Join(dir, "iam.yaml")
	if err := os.WriteFile(cfg, fmt.Appendf(nil, `dev: true
server: {public_addr: %q, admin_addr: %q, public_url: "http://localhost:%s"}
storage: {driver: sqlite, path: %q}
ephemeral: {driver: memory}
keystore: {driver: file, path: %q}
event_sink: {driver: stdout}
notifier: {driver: dev}
security: {operator: {require_passkey: false}}
features: [org, warnings, service_accounts, resource_indicators, saml_idp, wsfed, custom_attributes, workload_identity, event_subscriptions, multi_realm,
  token_exchange, personal_access_tokens, org_managed_users, org_login_policy, acr, passkey_attestation, oidc_logout]
`, pub, adm, pub[strings.LastIndex(pub, ":")+1:], filepath.Join(dir, "iam.db"), filepath.Join(dir, "keys.json")), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) string {
		b, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("iam %v: %v\n%s", args, err, b)
		}
		return string(b)
	}
	run("keys", "generate", "-out", filepath.Join(dir, "keys.json"))
	run("migrate", "-config", cfg)
	_, link, _ := strings.Cut(run("operator", "create", "-config", cfg, "-email", "ops@example.com"), "one-time login token")
	link = strings.Split(link, "\n")[1]

	ctx, cancel := context.WithCancel(context.Background())
	serve := exec.CommandContext(ctx, bin, "serve", "-config", cfg)
	var logs bytes.Buffer
	serve.Stderr = &logs
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_ = serve.Wait()
		if t.Failed() {
			t.Logf("iam:\n%s", logs.String())
		}
	})
	for i := 0; ; i++ {
		if resp, err := http.Get("http://" + pub + "/healthz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				break
			}
		}
		if i > 200 {
			t.Fatal("iam が動かない")
		}
		time.Sleep(50 * time.Millisecond)
	}
	var login struct{ Token string }
	post(t, "http://"+pub+"/v1/login/link:redeem", "", map[string]any{"token": link, "return_token": true}, &login)
	var u struct {
		ID string `json:"user_id"`
	}
	post(t, "http://"+adm+"/v1/admin/users", login.Token, map[string]any{"email": "boss@example.com"}, &u)
	return "http://" + adm, login.Token, u.ID
}

// tf は 1 つのディレクトリ（構成と state）で tofu を動かす。
type tf struct {
	bin, dir string
	env      []string
}

func (c tf) run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(c.bin, args...)
	cmd.Dir, cmd.Env = c.dir, c.env
	b, err := cmd.CombinedOutput()
	if e, ok := errors.AsType[*exec.ExitError](err); ok {
		return string(b), e.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(b), 0
}

func (c tf) must(t *testing.T, args ...string) string {
	t.Helper()
	out, code := c.run(t, args...)
	if code != 0 {
		t.Fatalf("%v: exit %d\n%s", args, code, out)
	}
	return out
}

func (c tf) write(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// clean は、もう一度 plan しても差分が無いことを確かめる。
func (c tf) clean(t *testing.T, when string) {
	t.Helper()
	if out, code := c.run(t, "plan", "-detailed-exitcode", "-no-color"); code != 0 {
		t.Fatalf("%s: 差分がある（exit %d）\n%s", when, code, out)
	}
}

type change struct {
	Address string
	Change  struct {
		Actions       []string
		Before, After map[string]any
	}
}

func (c tf) plan(t *testing.T, args ...string) []change {
	t.Helper()
	c.must(t, append([]string{"plan", "-out=tfplan"}, args...)...)
	var p struct {
		ResourceChanges []change `json:"resource_changes"`
	}
	cmd := exec.Command(c.bin, "show", "-json", "tfplan")
	cmd.Dir, cmd.Env = c.dir, c.env
	b, err := cmd.Output()
	if err != nil || json.Unmarshal(b, &p) != nil {
		t.Fatalf("show: %v", err)
	}
	return slices.DeleteFunc(p.ResourceChanges, func(x change) bool { return slices.Equal(x.Change.Actions, []string{"no-op"}) })
}

func newTF(t *testing.T, url, token string) func() tf {
	t.Helper()
	bin := os.Getenv("IAM_TEST_TOFU")
	if bin == "" {
		t.Skip("IAM_TEST_TOFU is not set")
	}
	dir := t.TempDir()
	goBuild(t, ".", filepath.Join(dir, "terraform-provider-iam"))
	rc := filepath.Join(dir, "rc")
	if err := os.WriteFile(rc, fmt.Appendf(nil, "provider_installation {\n  dev_overrides { \"imohiyoko/iam\" = %q }\n  direct {}\n}\n", dir), 0o600); err != nil {
		t.Fatal(err)
	}
	return func() tf {
		return tf{bin: bin, dir: t.TempDir(), env: append(os.Environ(), "TF_CLI_CONFIG_FILE="+rc, "TF_IN_AUTOMATION=1", "TF_INPUT=0", "CHECKPOINT_DISABLE=1",
			"IAM_ADMIN_URL="+url, "IAM_API_KEY="+token)}
	}
}

func testCertificate(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sp"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAcceptance(t *testing.T) {
	if os.Getenv("IAM_TEST_TOFU") == "" {
		t.Skip("IAM_TEST_TOFU is not set")
	}
	ctx := context.Background()
	url, token, user := startIAM(t)
	workspace := newTF(t, url, token)
	api, err := admin.New(admin.Config{BaseURL: url, Auth: admin.APIKey(token)})
	if err != nil {
		t.Fatal(err)
	}
	full, err := os.ReadFile("testdata/full.tf")
	if err != nil {
		t.Fatal(err)
	}
	vars, _ := json.Marshal(map[string]string{"user_id": user, "certificate": testCertificate(t)})

	main := workspace()
	main.write(t, "main.tf", string(full))
	main.write(t, "terraform.tfvars.json", string(vars))
	main.must(t, "apply", "-auto-approve", "-no-color")
	main.clean(t, "作った後")

	// どのリソースも full.tf に出てくる。
	type resourceState struct {
		Address, Type string
		Values        map[string]any
	}
	var state struct {
		Values struct {
			Root struct{ Resources []resourceState } `json:"root_module"`
		}
	}
	if err := json.Unmarshal([]byte(main.must(t, "show", "-json")), &state); err != nil {
		t.Fatal(err)
	}
	byAddress := map[string]resourceState{}
	for _, r := range state.Values.Root.Resources {
		byAddress[r.Address] = r
	}
	var imports strings.Builder
	for _, k := range kinds() {
		n := 0
		for _, r := range state.Values.Root.Resources {
			if r.Type != "iam_"+k.name {
				continue
			}
			n++
			var id []string
			if !k.setting {
				for _, p := range k.parents {
					id = append(id, r.Values[p.name].(string))
				}
			}
			fmt.Fprintf(&imports, "import {\n  to = %s\n  id = %q\n}\n", r.Address, strings.Join(append(id, r.Values["id"].(string)), "/"))
		}
		if n == 0 {
			t.Errorf("iam_%s を testdata/full.tf で使っていない", k.name)
		}
	}
	for _, a := range []string{"iam_client.shop", "iam_service_account_credential.ci", "iam_event_subscription.siem"} {
		if s := byAddress[a].Values["client_secret"]; s == nil && byAddress[a].Values["secret"] == nil {
			t.Errorf("%s の秘密が state に無い", a)
		}
	}

	t.Run("import", func(t *testing.T) {
		c := workspace()
		c.write(t, "main.tf", string(full))
		c.write(t, "terraform.tfvars.json", string(vars))
		c.write(t, "import.tf", imports.String())
		// iam が返さない項目と、書いても効かない項目だけは、state に入れる更新が 1 回出る。作り直しや作成は出ない。
		allowed := map[string][]string{"iam_org.acme": {"owner_id"}, "iam_connection.google": {"client_secret", "preset"},
			"iam_client.api": {"frontchannel_logout_session_required"}}
		for _, x := range c.plan(t) {
			var fields []string
			for k := range x.Change.After {
				if fmt.Sprint(x.Change.Before[k]) != fmt.Sprint(x.Change.After[k]) {
					fields = append(fields, k)
				}
			}
			slices.Sort(fields)
			if !slices.Equal(x.Change.Actions, []string{"update"}) || !slices.Equal(fields, allowed[x.Address]) {
				t.Errorf("%s: %v %v", x.Address, x.Change.Actions, fields)
			}
		}
		c.must(t, "apply", "-auto-approve", "-no-color")
		c.clean(t, "取り込んだ後")
	})

	t.Run("generate config", func(t *testing.T) {
		c := workspace()
		c.write(t, "main.tf", "terraform {\n  required_providers {\n    iam = { source = \"imohiyoko/iam\" }\n  }\n}\n")
		var some strings.Builder
		for _, b := range strings.SplitAfter(imports.String(), "}\n") { // 秘密が要るもの以外
			if b != "" && !strings.Contains(b, "iam_connection") && !strings.Contains(b, "iam_org.") {
				some.WriteString(b)
			}
		}
		c.write(t, "import.tf", some.String())
		c.must(t, "plan", "-generate-config-out=generated.tf", "-no-color")
		if l := c.plan(t); len(l) != 0 {
			t.Fatalf("書き出したコードに差分がある: %+v", l)
		}
	})

	t.Run("drift", func(t *testing.T) {
		id := byAddress["iam_client.shop"].Values["id"].(string)
		have, err := api.Clients().Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		in, _ := api.Clients().Input(have)
		in.PkceOptional = new(true)
		if _, err := api.Clients().Update(ctx, id, in); err != nil {
			t.Fatal(err)
		}
		realm := byAddress["iam_realm.acme"].Values["id"].(string)
		if _, err := api.Realms().Update(ctx, realm, admin.RealmInput{Slug: "acme", Settings: &admin.RealmSettings{Timezone: new("UTC"),
			OrgCreation: new(admin.RealmSettingsOrgCreation("operators_only"))}}); err != nil {
			t.Fatal(err)
		}
		if err := api.Groups().Delete(ctx, byAddress["iam_group.ops"].Values["id"].(string)); err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, x := range main.plan(t) {
			got[x.Address] = strings.Join(x.Change.Actions, ",")
			if x.Address == "iam_client.shop" && (x.Change.Before["pkce_optional"] != true || x.Change.After["pkce_optional"] != nil) {
				t.Errorf("client: %+v", x.Change)
			}
		}
		want := map[string]string{"iam_client.shop": "update", "iam_realm.acme": "update", "iam_group.ops": "create", "iam_group_member.ci": "create"}
		for a, w := range want {
			if got[a] != w {
				t.Errorf("%s: %q、%q のはず（全体 %v）", a, got[a], w, got)
			}
		}
		main.must(t, "apply", "-auto-approve", "-no-color")
		main.clean(t, "ずれを直した後")
		r, err := api.Realms().Get(ctx, realm)
		if err != nil || r.Settings.Timezone != "Asia/Tokyo" || r.Settings.OrgCreation != "operators_only" { // 書いていない項目は変えない
			t.Fatalf("realm: %+v %v", r.Settings, err)
		}
	})

	t.Run("change", func(t *testing.T) {
		text := string(full)
		for _, r := range [][2]string{
			{`token_endpoint_auth_method = "client_secret"
}`, `token_endpoint_auth_method = "none"
}`}, // 秘密が要らなくなる
			{`["users:read", "groups:manage"]`, `["users:read"]`},
			{`  event_types = ["login.", "client."]`, `  enabled = false`},
			{`require_sso              = false`, `min_aal = 2`},
			{`  idle_timeout_seconds = 600` + "\n", ``},
			{`auth_within = 300`, `auth_within = 600`}, // 付与は作り直し
			{`timezone    = "Asia/Tokyo"`, `timezone    = "UTC"`},
			{`client_secret = "s3cret"`, `client_secret = "rotated"`},
			{`index = 1, default = true`, `index = 2`},
			{`require_expiry       = true`, `require_expiry       = false`},
			{`resource "iam_client_token_exchange" "shop" {
  client_id = iam_client.shop.id
  audiences = [iam_client.api.id]
}`, ``},
		} {
			if strings.Count(text, r[0]) != 1 {
				t.Fatalf("%q が full.tf に %d 個", r[0], strings.Count(text, r[0]))
			}
			text = strings.Replace(text, r[0], r[1], 1)
		}
		main.write(t, "main.tf", text)
		got := map[string]string{}
		for _, x := range main.plan(t) {
			got[x.Address] = strings.Join(x.Change.Actions, ",")
		}
		want := map[string]string{"iam_role_binding.ops": "delete,create", "iam_client_token_exchange.shop": "delete"}
		for _, a := range []string{"iam_client.shop", "iam_connection.google", "iam_event_subscription.siem", "iam_org_settings.acme",
			"iam_personal_access_token_policy.this", "iam_realm.acme", "iam_role.helpdesk", "iam_saml_service_provider.app"} {
			want[a] = "update"
		}
		if !maps.Equal(got, want) {
			t.Errorf("計画: %v、%v のはず", got, want)
		}
		main.must(t, "apply", "-auto-approve", "-no-color")
		main.clean(t, "変えた後")
	})

	t.Run("example", func(t *testing.T) {
		text, err := os.ReadFile("example/main.tf")
		if err != nil {
			t.Fatal(err)
		}
		c := workspace()
		c.write(t, "main.tf", string(text))
		if l := c.plan(t, "-var=audience=https://iam.example", "-var=repository=acme/infra-iam"); len(l) != 4 {
			t.Fatalf("計画: %+v", l)
		}
	})

	t.Run("bad input", func(t *testing.T) {
		c := workspace()
		head := "terraform {\n  required_providers {\n    iam = { source = \"imohiyoko/iam\" }\n  }\n}\n"
		for _, x := range [][2]string{
			{`resource "iam_role_binding" "x" {
  role = "realm:owner"
  principal_type = "user"
  principal_id = "x"
  condition = "not json"
}`, "JSON"},
			{`import {
  to = iam_org_domain.x
  id = "dom_1"
}
resource "iam_org_domain" "x" {
  org_id = "org_1"
  domain = "x.example"
}`, "<org_id>/<id>"},
			{`resource "iam_personal_access_token_policy" "x" {
  max_lifetime_seconds = 60
  allowed_scopes = []
  require_expiry = false
}`, "もう決めてあります"},
			{fmt.Sprintf(`resource "iam_app_access" "x" {
  kind = "client"
  app_id = %q
  orgs = ["org_1"]
  groups = []
  users = []
}`, byAddress["iam_client.api"].Values["id"]), "もう決めてあります"},
		} {
			c.write(t, "main.tf", head+x[0])
			if out, _ := c.run(t, "plan", "-no-color"); !strings.Contains(out, x[1]) {
				t.Errorf("%q が出ない:\n%s", x[1], out)
			}
		}
	})

	main.must(t, "destroy", "-auto-approve", "-no-color")
	if l, err := api.Clients().List(ctx); err != nil || len(l) != 0 {
		t.Fatalf("残った連携先: %v %v", l, err)
	}
	if p, err := api.PersonalAccessTokenPolicy().Get(ctx); err != nil || p.MaxLifetimeSeconds != 0 {
		t.Fatalf("ポリシーが既定に戻っていない: %+v %v", p, err)
	}
}
