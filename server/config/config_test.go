package config

import (
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`
dev: true
storage:
  driver: memory
keystore:
  driver: file
  path: /etc/iam/keys.json
features: [org]
security:
  session:
    absolute_lifetime: {default: 7d, min: 1h, max: 30d}
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Storage.Driver != "memory" || c.Storage.Options["path"] != "" {
		t.Fatalf("storage = %+v", c.Storage)
	}
	if c.KeyStore.Options["path"] != "/etc/iam/keys.json" {
		t.Fatalf("keystore = %+v", c.KeyStore)
	}
	if c.Ephemeral.Driver != "memory" || c.Notifier.Driver != "dev" {
		t.Fatalf("defaults not applied: %+v %+v", c.Ephemeral, c.Notifier)
	}
	if c.Features == nil || len(*c.Features) != 1 {
		t.Fatalf("features = %v", c.Features)
	}
	if got := c.Security.Session.AbsoluteLifetime.Default.D(); got != 7*24*time.Hour {
		t.Fatalf("lifetime = %v", got)
	}
}

func TestSessionLifetime(t *testing.T) {
	c, err := Parse([]byte(`
dev: true
security:
  session:
    by_aal:
      aal1: {absolute_lifetime: 1d, idle_timeout: 1h}
      aal2: {offline_max_ttl: 30d}
    lifetime_classes:
      - {name: synced_passkey, aal: 2, passkey: {}, idle_timeout: 2h}
      - {name: vendor, aal: 2, passkey: {aaguids: [4A6C1A2B-0000-4000-8000-00000000000A], attested: true}}
`))
	if err != nil {
		t.Fatal(err)
	}
	by := c.Security.Session.LifetimeByAAL()
	if len(by) != 2 || by[1].AbsoluteLifetime.D() != 24*time.Hour || by[1].IdleTimeout.D() != time.Hour || by[2].OfflineMaxTTL.D() != 30*24*time.Hour {
		t.Fatalf("by_aal = %+v", by)
	}
	cs := c.Security.Session.LifetimeClasses
	if len(cs) != 2 || cs[0].IdleTimeout.D() != 2*time.Hour || cs[1].AAL != 2 || !cs[1].Passkey.Attested || len(cs[1].Passkey.AAGUIDs) != 1 {
		t.Fatalf("lifetime_classes = %+v", cs)
	}
	if c, err = Parse([]byte("dev: true\n")); err != nil || c.Security.Session.LifetimeByAAL() != nil {
		t.Fatalf("unset by_aal = %v, %v", c.Security.Session.LifetimeByAAL(), err)
	}
}

func TestParseEmptyUsesDefaults(t *testing.T) {
	c, err := Parse([]byte("dev: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Storage.Driver != "sqlite" || c.Features != nil {
		t.Fatalf("%+v", c)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown field":           "dev: true\nbogus: 1\n",
		"dev notifier":            "notifier: {driver: dev}\n",
		"same addr":               "dev: true\nserver: {public_addr: ':1', admin_addr: ':1'}\n",
		"bad range":               "dev: true\nsecurity: {session: {absolute_lifetime: {default: 100d, min: 1h, max: 90d}}}\n",
		"bad timezone":            "dev: true\nrealm: {slug: x, timezone: Mars/Base}\n",
		"bad duration":            "dev: true\noutbox: {interval: 1x}\n",
		"overflow days":           "dev: true\noutbox: {interval: 106752d}\n",
		"negative min":            "dev: true\nsecurity: {session: {max_auth_age: {default: 15m, min: -1h, max: 1d}}}\n",
		"options without driver":  "dev: true\nstorage: {path: /var/lib/iam/iam.db}\n",
		"entitlements no driver":  "dev: true\nentitlements: {storage: {path: /var/lib/iam/ent.db}}\n",
		"entitlements negative":   "dev: true\nentitlements: {unpaid_suspension: -1d}\n",
		"entitlements service":    "dev: true\nentitlements: {services: {Bad_Name: {data_retention: 1d}}}\n",
		"public_url path":         "dev: true\nserver: {public_url: 'https://id.example.com/iam'}\n",
		"public_url query":        "dev: true\nserver: {public_url: 'https://id.example.com?x=1'}\n",
		"public_url empty query":  "dev: true\nserver: {public_url: 'https://id.example.com/?'}\n",
		"public_url fragment":     "dev: true\nserver: {public_url: 'https://id.example.com#a'}\n",
		"public_url userinfo":     "dev: true\nserver: {public_url: 'https://u:p@id.example.com'}\n",
		"email storage":           "dev: true\nrealm: {slug: x, email_storage: plain}\n",
		"negative retention":      "dev: true\nrealm: {slug: x, audit_retention: -1h}\n",
		"unknown hook":            "dev: true\nhooks: {pre_login: {}}\n",
		"hook timeout":            "dev: true\nhooks: {pre_token: {timeout: 6s}}\n",
		"hook http":               "hooks: {pre_token: {url: 'http://hooks.example.com', secret_env: S}}\n",
		"hook without secret":     "dev: true\nhooks: {pre_token: {url: 'https://hooks.example.com'}}\n",
		"hook secret without url": "dev: true\nhooks: {pre_token: {secret_env: S}}\n",
		"bad trusted proxy":       "dev: true\nserver: {trusted_proxies: [proxy.example.com]}\n",
		"short mapped proxy":      "dev: true\nserver: {trusted_proxies: ['::ffff:0.0.0.0/95']}\n",
		"cert header no proxies":  "dev: true\nserver: {client_certificates: {header: X-Client-Cert}}\n",
		"cert header bad proxy":   "dev: true\nserver: {client_certificates: {header: X-Client-Cert, proxies: [proxy]}}\n",
		"cert header format":      "dev: true\nserver: {client_certificates: {header: X, proxies: [10.0.0.1], header_format: xml}}\n",
		"mtls without cert":       "dev: true\nserver: {client_certificates: {mtls_addr: ':8443'}}\n",
		"retired before access":   "dev: true\noidc: {access_token_ttl: 8d}\n",
		"by_aal unknown key":      "dev: true\nsecurity: {session: {by_aal: {aal4: {idle_timeout: 1h}}}}\n",
		"by_aal negative":         "dev: true\nsecurity: {session: {by_aal: {aal1: {idle_timeout: -1h}}}}\n",
		"by_aal offline order":    "dev: true\nsecurity: {session: {by_aal: {aal1: {offline_idle_ttl: 10d, offline_max_ttl: 5d}}}}\n",
		"class bad name":          "dev: true\nsecurity: {session: {lifetime_classes: [{name: Bad, aal: 2}]}}\n",
		"class aal name":          "dev: true\nsecurity: {session: {lifetime_classes: [{name: aal2, aal: 2}]}}\n",
		"class duplicate":         "dev: true\nsecurity: {session: {lifetime_classes: [{name: x, aal: 2}, {name: x, aal: 1}]}}\n",
		"class aal range":         "dev: true\nsecurity: {session: {lifetime_classes: [{name: x, aal: 4}]}}\n",
		"class bad aaguid":        "dev: true\nsecurity: {session: {lifetime_classes: [{name: x, aal: 2, passkey: {aaguids: [apple]}}]}}\n",
		"class negative":          "dev: true\nsecurity: {session: {lifetime_classes: [{name: x, aal: 2, idle_timeout: -1h}]}}\n",
		"imp pending short":       "dev: true\noidc: {impersonation: {request: {pending_ttl: 30m}}}\n",
		"imp window over max":     "dev: true\noidc: {impersonation: {request: {window_default: 3h, window_max: 2h}}}\n",
		"imp window max long":     "dev: true\noidc: {impersonation: {request: {window_max: 25h}}}\n",
		"imp approvers":           "dev: true\noidc: {impersonation: {unconsented: {approvers: 4}}}\n",
		"imp approvers negative":  "dev: true\noidc: {impersonation: {unconsented: {approvers: -1}}}\n",
		"imp hold long":           "dev: true\noidc: {impersonation: {unconsented: {notify_hold_max: 400d}}}\n",
		"stale_after negative":    "dev: true\nsecurity: {takeover: {stale_after: -1h}}\n",
		"mtls same addr":          "dev: true\nserver: {public_addr: ':1', admin_addr: ':2', client_certificates: {mtls_addr: ':1', cert_file: a, key_file: b}}\n",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestMethodSettings(t *testing.T) {
	c, err := Parse([]byte("dev: true\nmethods:\n  x509: {realms: {default: {mapping: san_upn}}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Realms map[string]struct{ Mapping string } `yaml:"realms"`
	}
	if err := c.MethodSettings("x509")(&v); err != nil || v.Realms["default"].Mapping != "san_upn" {
		t.Fatalf("method settings = %+v, %v", v, err)
	}
	// 知らない項目はエラー（綴りの誤りで黙って既定値にしない）。
	c, err = Parse([]byte("dev: true\nmethods:\n  x509: {realms: {default: {mappnig: san_upn}}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.MethodSettings("x509")(&v); err == nil {
		t.Fatal("unknown field accepted")
	}
	var m map[string]string
	if err := c.MethodSettings("sms")(&m); err != nil || m != nil {
		t.Fatalf("absent settings = %v, %v", m, err)
	}
}

func TestHooks(t *testing.T) {
	c, err := Parse([]byte("dev: true\nhooks:\n  pre_token: {url: 'http://localhost:9000/hook', secret_env: HOOK_SECRET, timeout: 1s, fail_open: true}\n  post_authentication: {}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if h := c.Hooks["pre_token"]; h.SecretEnv != "HOOK_SECRET" || h.Timeout.D() != time.Second || !h.FailOpen {
		t.Fatalf("hooks = %+v", c.Hooks)
	}
}

func TestPublicURLAcceptsOrigin(t *testing.T) {
	for _, u := range []string{"https://id.example.com", "https://id.example.com/", "http://localhost:8080"} {
		if _, err := Parse([]byte("dev: true\nserver: {public_url: '" + u + "'}\n")); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "15m": 15 * time.Minute} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	for _, in := range []string{"d", "1.5d", "xd"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("%s: want error", in)
		}
	}
}

func TestExternalIDsMustBeRandom(t *testing.T) {
	if _, err := Parse([]byte("dev: true\nids: {external: uuidv7}\n")); err == nil || !strings.Contains(err.Error(), "ids.external") {
		t.Fatalf("want ids.external error, got %v", err)
	}
	if _, err := Parse([]byte("dev: true\nids: {internal: sequential}\n")); err == nil || !strings.Contains(err.Error(), "ids.internal") {
		t.Fatalf("want ids.internal error, got %v", err)
	}
	if _, err := Parse([]byte("dev: true\nids: {internal: random}\n")); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeyRelyingParty(t *testing.T) {
	c, err := Parse([]byte("dev: true\nserver: {public_url: \"https://id.example.com\"}\nrealm: {slug: acme}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if rp, name, origins, ok := c.PasskeyRP(); !ok || rp != "id.example.com" || name != "acme" || len(origins) != 1 || origins[0] != "https://id.example.com" {
		t.Fatalf("defaults = %q %q %v %v", rp, name, origins, ok)
	}
	c, err = Parse([]byte("dev: true\npasskey: {rp_id: example.com, origins: [\"https://id.example.com\", \"https://app.example.net\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if rp, _, origins, ok := c.PasskeyRP(); !ok || rp != "example.com" || len(origins) != 2 {
		t.Fatalf("explicit = %q %v %v", rp, origins, ok)
	}
	if _, _, _, ok := Default().PasskeyRP(); ok {
		t.Fatal("passkeys must be disabled without public_url or rp_id")
	}
	for _, y := range []string{
		"passkey: {rp_id: example.com}\n",
		"passkey: {rp_id: \"https://example.com\", origins: [\"https://example.com\"]}\n",
		"passkey: {rp_id: example.com, origins: [\"ftp://example.com\"]}\n",
		"passkey: {rp_id: example.com, origins: [\"https://example.com/login\"]}\n",
	} {
		if _, err := Parse([]byte("dev: true\n" + y)); err == nil || !strings.Contains(err.Error(), "passkey") {
			t.Errorf("%s: want passkey error, got %v", y, err)
		}
	}
}

func TestSecondFactorAndPasswordRules(t *testing.T) {
	for _, y := range []string{
		"dev: true\nsecurity: {second_factor: {ttl: 2h}}\n",
		"dev: true\nsecurity: {second_factor: {max_attempts: 0}}\n",
		"dev: true\nsecurity: {password: {argon2: {memory_kib: 4}}}\n",
		"dev: true\nsecurity: {password: {argon2: {parallelism: 0}}}\n",
		// 本番では OWASP の下限より軽くできない。
		"security: {password: {argon2: {memory_kib: 8192}}}\n",
		"security: {password: {argon2: {iterations: 1}}}\n",
		"dev: true\nsecurity: {suspension_categories: [billing]}\n",
		"dev: true\nsecurity: {recovery: {methods: [sms]}}\n",
		"dev: true\nsecurity: {recovery: {ttl: 2h}}\n",
		"dev: true\nsecurity: {suspension_categories: [Fraud]}\n",
	} {
		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), "security.") {
			t.Errorf("%s: want a security error, got %v", y, err)
		}
	}
	if _, err := Parse([]byte("dev: true\nsecurity: {suspension_categories: [fraud_review]}\n")); err != nil {
		t.Errorf("extra category: %v", err)
	}
	if _, err := Parse([]byte("dev: true\nsecurity: {password: {argon2: {memory_kib: 8, iterations: 1}}}\n")); err != nil {
		t.Errorf("light params in dev: %v", err)
	}
}

func TestTrustedProxyPrefixes(t *testing.T) {
	s := Server{TrustedProxies: []string{"192.0.2.0/24", "::ffff:198.51.100.0/120", "::ffff:203.0.113.7", "2001:db8::/32", "10.0.0.1"}}
	got, err := s.TrustedProxyPrefixes()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.7/32", "2001:db8::/32", "10.0.0.1/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i, p := range got {
		if p.String() != want[i] {
			t.Errorf("%d: got %s, want %s", i, p, want[i])
		}
	}
}

// entitlements の Storage は省略すると IAM の storage と同じ設定（ADR 0131）。
func TestEntitlementsStorage(t *testing.T) {
	c, err := Parse([]byte("dev: true\nstorage: {driver: sqlite, path: /var/lib/iam/iam.db}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.EntitlementsStorage(); got.Driver != "sqlite" || got.Options["path"] != "/var/lib/iam/iam.db" {
		t.Fatalf("default: %+v", got)
	}
	c, err = Parse([]byte("dev: true\nentitlements: {storage: {driver: postgres, dsn: 'postgres://ent'}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.EntitlementsStorage(); got.Driver != "postgres" || got.Options["dsn"] != "postgres://ent" {
		t.Fatalf("separate: %+v", got)
	}
}

// 日数は全体の値を連携先ごとに上書きできる（ADR 0131）。
func TestEntitlementsTiming(t *testing.T) {
	c, err := Parse([]byte("dev: true\nentitlements: {unpaid_suspension: 10d, services: {docs: {data_retention: 90d}}}\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := c.EntitlementsSettings()
	if got := s.For("docs"); got.UnpaidSuspension != 10*24*time.Hour || got.DataRetention != 90*24*time.Hour || got.StaleIfError != 24*time.Hour {
		t.Fatalf("docs: %+v", got)
	}
	if got := s.For("crm"); got.DataRetention != 30*24*time.Hour {
		t.Fatalf("crm: %+v", got)
	}
}

func TestMetricsAddr(t *testing.T) {
	for addr, ok := range map[string]bool{"": true, "127.0.0.1:9090": true, ":8080": false, "127.0.0.1:8081": false} {
		c := Default()
		c.Dev, c.Server.MetricsAddr = true, addr
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("metrics_addr %q: %v", addr, err)
		}
	}
}
