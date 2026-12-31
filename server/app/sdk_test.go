package app

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/sdk/admin"
	"github.com/imohiyoko/iam/shared/feature"
)

// 管理 API の SDK（sdk/admin。ADR 0170）を、本物のハンドラーを相手に確かめる。

func newSDK(t *testing.T, base string, auth admin.Auth) *admin.API {
	t.Helper()
	c, err := admin.New(admin.Config{BaseURL: base, Auth: auth, MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// sdkEnv は、realm:owner のサービスアカウントの client credentials で呼ぶ SDK。infra-iam のような使い方と同じ。
func sdkEnv(t *testing.T, l *loginEnv, owner string) (c *admin.API, base string) {
	t.Helper()
	srv := httptest.NewServer(l.a.AdminHandler())
	t.Cleanup(srv.Close)
	id, secret := l.serviceAccountSecret(t, owner, "infra-iam")
	if code, out := l.admin(t, "/v1/admin/role-bindings", owner, map[string]any{"role": role.RealmOwner, "principal_type": "service_account",
		"principal_id": id}); code != 201 {
		t.Fatalf("grant: %d %v", code, out)
	}
	return newSDK(t, srv.URL, admin.ClientCredentials(id, secret)), srv.URL
}

func sdkFeatures() []string {
	return []string{feature.ServiceAccounts, feature.ResourceIndicators, feature.SAMLIdP, feature.WSFed, feature.CustomAttributes, feature.WorkloadIdentity,
		feature.EventSubscriptions, feature.Org, feature.MultiRealm, feature.TokenExchange, feature.PersonalAccessTokens, feature.OrgManagedUsers,
		feature.OrgLoginPolicy, feature.ACR, feature.PasskeyAttestation, feature.OIDCLogout}
}

func noDiff[In, Out any](t *testing.T, r admin.Resource[In, Out], when string, want In, have Out) {
	t.Helper()
	if d, err := r.Diff(want, have); err != nil || len(d) != 0 {
		t.Fatalf("%s: diff = %v %v", when, d, err)
	}
}

// lifecycle は、作成から削除までを通し、どの段階でも「望む内容」と読み直した内容に差が出ないことを確かめる。
// wants は順に置き換える内容（最初のもので作る）。
func lifecycle[In, Out any](t *testing.T, name string, r admin.Resource[In, Out], wants ...In) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		ctx := context.Background()
		out, err := r.Create(ctx, wants[0])
		if err != nil {
			t.Fatal(err)
		}
		id := r.ID(out)
		mine := func(o Out) bool { return r.ID(o) == id }
		noDiff(t, r, "created", wants[0], out)
		for i, want := range wants {
			if i > 0 {
				have, err := r.Get(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if d, err := r.Diff(want, have); err != nil || len(d) == 0 {
					t.Fatalf("change %d is not detected: %v %v", i, d, err)
				}
				if _, o, err := r.Ensure(ctx, mine, want); err != nil || o != admin.Updated {
					t.Fatalf("ensure %d: %s %v", i, o, err)
				}
			}
			have, err := r.Get(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			noDiff(t, r, "read back", want, have)
			if _, o, err := r.Ensure(ctx, mine, want); err != nil || o != admin.Unchanged {
				t.Fatalf("ensure again: %s %v", o, err)
			}
			// 取り込んだ内容は、そのまま望む内容として使える。
			in, err := r.Input(have)
			if err != nil {
				t.Fatal(err)
			}
			noDiff(t, r, "imported", in, have)
		}
		for range 2 { // 2 度目は、もう無い
			if err := r.Delete(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := r.Get(ctx, id); !admin.IsNotFound(err) {
			t.Fatalf("get deleted: %v", err)
		}
	})
}

func TestSDKResources(t *testing.T) {
	ctx := context.Background()
	l := featureEnv(t, nil, sdkFeatures()...)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	c, _ := sdkEnv(t, l, owner)

	cert := base64.StdEncoding.EncodeToString(samlTestSP.cert)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: samlTestSP.cert}))
	sa, err := c.ServiceAccounts().Create(ctx, admin.ServiceAccountInput{Name: "worker"})
	if err != nil {
		t.Fatal(err)
	}

	lifecycle(t, "clients", c.Clients(),
		admin.ClientInput{Name: "Shop", RedirectUris: []string{"https://shop.example.com/b", "https://shop.example.com/a"}, TokenEndpointAuthMethod: "client_secret"},
		admin.ClientInput{Name: "Shop 2", RedirectUris: []string{"https://shop.example.com/a"}, TokenEndpointAuthMethod: "client_secret",
			PostLogoutRedirectUris: &[]string{"https://shop.example.com/bye"}, IdTokenSignedResponseAlg: new(admin.ClientInputIdTokenSignedResponseAlg("ML-DSA-65")),
			BackchannelLogoutUri: new("https://shop.example.com/logout"), PkceOptional: new(true)},
		admin.ClientInput{Name: " Shop 2", RedirectUris: []string{"https://shop.example.com/a"}, TokenEndpointAuthMethod: "client_secret", PkceOptional: new(false),
			FrontchannelLogoutSessionRequired: new(true)}, // URI が無いので、iam は false にする
		admin.ClientInput{Name: "Shop 2", RedirectUris: []string{"https://shop.example.com/a"}, TokenEndpointAuthMethod: "client_secret",
			FrontchannelLogoutUri: new("https://shop.example.com/front"), FrontchannelLogoutSessionRequired: new(true)})
	lifecycle(t, "catalogs", c.PermissionCatalogs(),
		admin.PermissionCatalogCreate{Prefix: "wiki", DisplayName: " Wiki ", Permissions: []admin.PermissionDef{{Name: "wiki.page:write"}, {Name: "wiki.page:read", Description: new("")}}},
		admin.PermissionCatalogCreate{Prefix: "wiki", DisplayName: "Wiki", Permissions: []admin.PermissionDef{{Name: "wiki.page:read", Description: new("読む")}}})
	lifecycle(t, "roles", c.Roles(),
		admin.RoleInput{Name: "helpdesk", Permissions: []string{"users:read", "groups:manage"}},
		admin.RoleInput{Name: "helpdesk2 ", Permissions: []string{"users:read"}})
	if r, err := c.Roles().Get(ctx, role.RealmOwner); err != nil || c.Roles().ID(r) != role.RealmOwner {
		t.Fatalf("builtin role: %+v %v", r, err)
	}
	lifecycle(t, "role bindings", c.RoleBindings(),
		admin.RoleBindingInput{Role: role.RealmSupport, PrincipalType: "service_account", PrincipalId: sa.Id, Condition: &map[string]any{"auth_within": 300, "attested": false}})
	lifecycle(t, "groups", c.Groups(), admin.GroupInput{Name: " ops "}, admin.GroupInput{Name: "ops2"})
	lifecycle(t, "attributes", c.Attributes(),
		admin.AttributeDefInput{Key: "department", Type: "string"},
		admin.AttributeDefInput{Key: "department", Type: "string", MaxLength: new(8), InToken: new(true)},
		admin.AttributeDefInput{Key: "department", Type: "string", MaxLength: new(0)})
	lifecycle(t, "enum attributes", c.Attributes(), admin.AttributeDefInput{Key: "tier", Type: "enum", Values: &[]string{"silver", "gold"}, Encrypted: new(true)})
	lifecycle(t, "service accounts", c.ServiceAccounts(), admin.ServiceAccountInput{Name: " ci"})
	lifecycle(t, "credentials", c.ServiceAccountCredentials(sa.Id), admin.ServiceAccountCredentialInput{Type: "client_secret",
		ExpiresAt: new(l.e.deps.Clock.Now().Add(time.Hour).In(time.FixedZone("", 9*3600)))})
	lifecycle(t, "connections", c.Connections(),
		admin.ConnectionInput{Slug: "google", Preset: "google", ClientId: "cid", ClientSecret: "s3cret", RedirectUris: []string{"https://app.example/callback"}},
		admin.ConnectionInput{Slug: "google", Preset: "google", ClientId: "cid2", ClientSecret: "s3cret", RedirectUris: []string{"https://app.example/callback"}})
	lifecycle(t, "event subscriptions", c.EventSubscriptions(),
		admin.EventSubscriptionInput{Url: "https://siem.example.com/hook", EventTypes: &[]string{"login.", "client."}, Enabled: new(false),
			Pii: new(admin.EventSubscriptionInputPii("pseudonymize"))},
		admin.EventSubscriptionInput{Url: "https://siem.example.com/通知"})
	lifecycle(t, "resources", c.OAuthResources(),
		admin.OAuthResourceInput{Uri: ordersAPI, Name: "Orders", Scopes: []string{"orders:write", "orders:read"}, ServiceAccounts: &[]string{sa.Id}},
		admin.OAuthResourceInput{Uri: ordersAPI, Name: "Orders ", Scopes: []string{}})
	lifecycle(t, "saml", c.SAMLServiceProviders(),
		admin.SAMLServiceProviderInput{EntityId: samlSP, Name: "App", Acs: []admin.SAMLEndpoint{{Url: samlACS}}},
		admin.SAMLServiceProviderInput{EntityId: samlSP, Name: "App", Acs: []admin.SAMLEndpoint{{Url: samlACS}, {Url: samlACS + "2", Index: new(1), Default: new(true)}},
			Slo: &[]admin.SAMLEndpoint{{Url: samlSPSLO, Binding: new("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect")}}, SigningCertificates: &[]string{certPEM},
			Attributes:   &[]admin.SAMLAttribute{{Source: "email", Name: "urn:oid:0.9.2342.19200300.100.1.3"}},
			NameIdFormat: new("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"), SignResponse: new(true), SignAssertion: new(false), AssertionLifetime: new(600)},
		admin.SAMLServiceProviderInput{EntityId: samlSP, Name: "App", Acs: []admin.SAMLEndpoint{{Url: samlACS}}, SigningCertificates: &[]string{cert},
			NameIdFormat: new("urn:oasis:names:tc:SAML:2.0:nameid-format:transient")})
	lifecycle(t, "wsfed", c.WSFedRelyingParties(),
		admin.WSFedRelyingPartyInput{Realm: wsfedRealm, Name: "SharePoint", ReplyUrls: []string{wsfedReply}},
		admin.WSFedRelyingPartyInput{Realm: wsfedRealm, Name: "SharePoint", ReplyUrls: []string{wsfedReply}, Claims: &[]admin.WSFedClaim{}, TokenLifetime: new(600)},
		admin.WSFedRelyingPartyInput{Realm: wsfedRealm, Name: " SharePoint", ReplyUrls: []string{wsfedReply}})
	lifecycle(t, "workload identity", c.WorkloadIdentityProviders(),
		admin.WorkloadIdentityProviderInput{Name: "GitHub", Issuer: wifIssuer, Audiences: []string{"https://iam.example"}},
		admin.WorkloadIdentityProviderInput{Name: "GitHub", Issuer: wifIssuer, Audiences: []string{"https://iam.example"}, Disabled: new(true), MaxTokenLifetime: new(600),
			Algorithms: &[]admin.WorkloadIdentityProviderInputAlgorithms{"ES256"}},
		admin.WorkloadIdentityProviderInput{Name: "GitHub", Issuer: wifIssuer, Audiences: []string{"https://iam.example"}, Algorithms: &[]admin.WorkloadIdentityProviderInputAlgorithms{}})
	wif, err := c.WorkloadIdentityProviders().Create(ctx, admin.WorkloadIdentityProviderInput{Name: "GitHub", Issuer: wifIssuer, Audiences: []string{"https://iam.example"}})
	if err != nil {
		t.Fatal(err)
	}
	lifecycle(t, "workload identity bindings", c.WorkloadIdentityBindings(wif.Id),
		admin.WorkloadIdentityBindingInput{ServiceAccountId: sa.Id, Conditions: []admin.WorkloadIdentityCondition{{Claim: "/repository", Equals: new("acme/app")}}})

	t.Run("orgs", func(t *testing.T) {
		_, _ = l.login(t, "boss@example.com")
		boss := l.userID(t, "boss@example.com")
		var ids []string
		for range 3 { // 名前は重ねられる
			o, err := c.Orgs().Create(ctx, admin.OrgInput{Name: "Acme", OwnerId: boss})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, o.Id)
		}
		named := func(o admin.Org) bool { return o.Name != nil && *o.Name == "Acme" }
		if _, _, err := c.Orgs().Ensure(ctx, named, admin.OrgInput{Name: "Acme", OwnerId: boss}); !errors.Is(err, admin.ErrAmbiguous) {
			t.Fatalf("ambiguous: %v", err)
		}
		first := func(o admin.Org) bool { return o.Id == ids[0] }
		if _, o, err := c.Orgs().Ensure(ctx, first, admin.OrgInput{Name: "Acme", OwnerId: boss}); err != nil || o != admin.Unchanged {
			t.Fatalf("ensure: %s %v", o, err)
		}
		if _, _, err := c.Orgs().Ensure(ctx, first, admin.OrgInput{Name: "Renamed", OwnerId: boss}); !errors.Is(err, admin.ErrReplace) {
			t.Fatalf("rename: %v", err)
		}
		if _, err := c.Orgs().Update(ctx, ids[0], admin.OrgInput{Name: "Renamed"}); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("update: %v", err)
		}
		lifecycle(t, "domains", c.OrgDomains(ids[0]), admin.OrgDomainInput{Domain: "Acme.example."})

		s := c.OrgSettings(ids[0])
		for n, want := range []admin.OrgSettings{
			{IdleTimeoutSeconds: new(int64(600))},
			{LoginPolicy: &admin.OrgLoginPolicy{MinAal: new(2)}},
			{LoginPolicy: &admin.OrgLoginPolicy{RequireSso: new(false), IpAllowlist: &[]string{"192.0.2.7/24", "::ffff:198.51.100.0/120"},
				MembershipEmailDomains: &[]string{"B.example", "a.example"}, Passkey: &admin.PasskeyPolicy{RequireAttestation: new(false), MinCertificationLevel: new(admin.PasskeyPolicyMinCertificationLevel("L1"))}},
				Requirements: &map[string]map[string]any{"app.payment:send": {"any": []any{map[string]any{"factors_at_least": 2, "attested": false}, map[string]any{"auth_within": 60}}}}},
			{LoginPolicy: &admin.OrgLoginPolicy{RequirePasskey: new(false)}},
		} {
			for i, outcome := range []admin.Outcome{admin.Updated, admin.Unchanged} {
				if _, o, err := s.Ensure(ctx, want); err != nil || o != outcome {
					t.Fatalf("settings %d-%d: %s %v", n, i, o, err)
				}
			}
		}

		// 使える人の絞り込み：空の一覧（だれも使えない）と、絞っていない（全員が使える）を取り違えない。
		cl, err := c.Clients().Create(ctx, admin.ClientInput{Name: "App", RedirectUris: []string{"https://a.example/cb"}, TokenEndpointAuthMethod: "none"})
		if err != nil {
			t.Fatal(err)
		}
		access := c.AppAccess("client", cl.ClientId)
		if _, err := access.Get(ctx); !admin.IsNotFound(err) {
			t.Fatalf("unrestricted: %v", err)
		}
		nobody := admin.AppAccessInput{Orgs: []string{}, Groups: []string{}, Users: []string{}}
		for i, outcome := range []admin.Outcome{admin.Updated, admin.Unchanged} {
			if out, o, err := access.Ensure(ctx, nobody); err != nil || o != outcome || !out.Restricted {
				t.Fatalf("access %d: %+v %s %v", i, out, o, err)
			}
		}
		if _, o, err := access.Ensure(ctx, admin.AppAccessInput{Orgs: ids[:2], Groups: []string{}, Users: []string{boss}}); err != nil || o != admin.Updated {
			t.Fatalf("access orgs: %s %v", o, err)
		}
		for range 2 {
			if err := access.Reset(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Orgs().Delete(ctx, ids[2]); err != nil {
			t.Fatal(err)
		}
		if o, err := c.Orgs().Get(ctx, ids[2]); err != nil || o.DeletionScheduledAt == nil {
			t.Fatalf("scheduled org: %+v %v", o, err)
		}
		if err := c.Orgs().Delete(ctx, ids[2]); err != nil {
			t.Fatalf("delete twice: %v", err)
		}
		if _, _, err := c.Orgs().Ensure(ctx, func(o admin.Org) bool { return o.Id == ids[2] }, admin.OrgInput{Name: "Acme", OwnerId: boss}); !errors.Is(err, admin.ErrDeleting) {
			t.Fatalf("ensure a scheduled org: %v", err)
		}
	})

	t.Run("members", func(t *testing.T) {
		g, err := c.Groups().Create(ctx, admin.GroupInput{Name: "crew"})
		if err != nil {
			t.Fatal(err)
		}
		m := admin.GroupMemberInput{PrincipalType: "service_account", PrincipalId: sa.Id}
		if err := c.AddGroupMember(ctx, g.Id, m); err != nil {
			t.Fatal(err)
		}
		if err := c.AddGroupMember(ctx, g.Id, m); !admin.HasCode(err, "member_exists") {
			t.Fatalf("add twice: %v", err)
		}
		if ms, err := c.GroupMembers(ctx, g.Id); err != nil || len(ms) != 1 || ms[0].PrincipalId != sa.Id {
			t.Fatalf("members: %v %v", ms, err)
		}
		for range 2 {
			if err := c.RemoveGroupMember(ctx, g.Id, "service_account", sa.Id); err != nil {
				t.Fatal(err)
			}
		}
	})

	t.Run("settings", func(t *testing.T) {
		twice := func(name string, ensure func() (admin.Outcome, error)) {
			t.Helper()
			for i, want := range []admin.Outcome{admin.Updated, admin.Unchanged} {
				if o, err := ensure(); err != nil || o != want {
					t.Fatalf("%s %d: %s %v", name, i, o, err)
				}
			}
		}
		twice("risk type", func() (admin.Outcome, error) {
			_, o, err := c.RiskType("payment.fraud").Ensure(ctx, admin.RiskTypeInput{Enabled: true})
			return o, err
		})
		twice("risk band", func() (admin.Outcome, error) {
			_, o, err := c.RiskType("payment.fraud").Ensure(ctx, admin.RiskTypeInput{Enabled: false, Band: &admin.RiskBand{Medium: 20, High: 50}})
			return o, err
		})
		twice("namespace", func() (admin.Outcome, error) {
			_, o, err := c.ActionNamespace("app.payment").Ensure(ctx, admin.ActionNamespaceInput{
				Requirements: &map[string]map[string]any{"app.payment:send": {"factors_at_least": 2}}})
			return o, err
		})
		twice("pat policy", func() (admin.Outcome, error) {
			_, o, err := c.PersonalAccessTokenPolicy().Ensure(ctx, admin.PersonalAccessTokenPolicyInput{MaxLifetimeSeconds: 86400, AllowedScopes: []string{"users:read"}, RequireExpiry: true})
			return o, err
		})
		cl, err := c.Clients().Create(ctx, admin.ClientInput{Name: "API", RedirectUris: []string{"https://api.example/cb"}, TokenEndpointAuthMethod: "client_secret"})
		if err != nil || cl.ClientSecret == nil {
			t.Fatalf("client: %v", err)
		}
		twice("token exchange", func() (admin.Outcome, error) {
			_, o, err := c.TokenExchange(cl.ClientId).Ensure(ctx, admin.TokenExchangePolicy{Audiences: []string{cl.ClientId}})
			return o, err
		})
	})

	t.Run("not found is not mistaken", func(t *testing.T) {
		if _, err := c.Clients().Get(ctx, "cli_00000000000000000000000000"); !admin.IsNotFound(err) {
			t.Fatalf("missing client: %v", err)
		}
		if err := c.Clients().Delete(ctx, "cli_00000000000000000000000000"); err != nil {
			t.Fatalf("delete missing: %v", err)
		}
		// 持ち主がいないのは入力の誤りで、Org が無いのとは違うが、作成のエラーとして返る。
		if _, err := c.Orgs().Create(ctx, admin.OrgInput{Name: "X", OwnerId: "usr_00000000000000000000000000"}); err == nil {
			t.Fatal("org without an owner")
		}
	})

	t.Run("realms", func(t *testing.T) {
		want := admin.RealmInput{Slug: "acme", Settings: &admin.RealmSettings{Timezone: new("Asia/Tokyo")}}
		out, err := c.Realms().Create(ctx, want)
		if err != nil {
			t.Fatal(err)
		}
		noDiff(t, c.Realms(), "created", want, out)
		slug := func(r admin.Realm) bool { return r.Slug == "acme" }
		want.Settings = &admin.RealmSettings{OrgCreation: new(admin.RealmSettingsOrgCreation("operators_only"))}
		for i, outcome := range []admin.Outcome{admin.Updated, admin.Unchanged} {
			out, o, err := c.Realms().Ensure(ctx, slug, want)
			if err != nil || o != outcome || out.Settings.Timezone != "Asia/Tokyo" {
				t.Fatalf("ensure %d: %+v %s %v", i, out, o, err)
			}
		}
		// 認証器のポリシーは丸ごと置き換わる。空にすれば消える。
		for n, p := range []admin.PasskeyPolicy{{RequireAttestation: new(true), MinCertificationLevel: new(admin.PasskeyPolicyMinCertificationLevel("L1"))}, {RequireAttestation: new(true)}, {}} {
			want.Settings = &admin.RealmSettings{PasskeyPolicy: &p}
			for i, outcome := range []admin.Outcome{admin.Updated, admin.Unchanged} {
				if _, o, err := c.Realms().Ensure(ctx, slug, want); err != nil || o != outcome {
					t.Fatalf("passkey policy %d-%d: %s %v", n, i, o, err)
				}
			}
		}
		want.Settings, want.Hosts = nil, &[]string{"ACME.example.com"}
		for i, outcome := range []admin.Outcome{admin.Updated, admin.Unchanged} {
			if _, o, err := c.Realms().Ensure(ctx, slug, want); err != nil || o != outcome {
				t.Fatalf("hosts %d: %s %v", i, o, err)
			}
		}
		if err := c.Realms().Delete(ctx, out.Id); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("delete: %v", err)
		}
	})
}

// 一覧はページをまたいですべて返す。
func TestSDKPagination(t *testing.T) {
	ctx := context.Background()
	l := featureEnv(t, nil, feature.ServiceAccounts)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	c, _ := sdkEnv(t, l, owner)
	before, err := c.ServiceAccounts().List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range 101 { // 1 ページの既定は 100
		if _, err := c.ServiceAccounts().Create(ctx, admin.ServiceAccountInput{Name: "bulk"}); err != nil {
			t.Fatal(err)
		}
	}
	if all, err := c.ServiceAccounts().List(ctx); err != nil || len(all) != len(before)+101 {
		t.Fatalf("list: %d %v", len(all), err)
	}
}

// フィーチャーが止まっているときの 404 を「消えた」とみなさない。
func TestSDKDisabledFeatureIsNotMissing(t *testing.T) {
	ctx := context.Background()
	l := featureEnv(t, nil, feature.ServiceAccounts)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	c, _ := sdkEnv(t, l, owner)
	_, err := c.OAuthResources().Get(ctx, "res_00000000000000000000000000")
	if err == nil || admin.IsNotFound(err) || !admin.HasCode(err, "resource_indicators_disabled") {
		t.Fatalf("get: %v", err)
	}
	if err := c.OAuthResources().Delete(ctx, "res_00000000000000000000000000"); err == nil {
		t.Fatal("delete succeeded while the feature is off")
	}
}

// CI の JWT で、鍵を置かずに呼ぶ（ADR 0116）。
func TestSDKWorkloadIdentity(t *testing.T) {
	ctx := context.Background()
	l := featureEnv(t, nil, feature.ServiceAccounts, feature.WorkloadIdentity)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	c, base := sdkEnv(t, l, owner)
	plat := newWIFPlatform(t)
	jwks := plat.jwks(t)
	p, err := c.WorkloadIdentityProviders().Create(ctx, admin.WorkloadIdentityProviderInput{Name: "GitHub", Issuer: wifIssuer,
		Audiences: []string{"https://iam.example"}, Jwks: &jwks})
	if err != nil {
		t.Fatal(err)
	}
	sa, err := c.ServiceAccounts().Create(ctx, admin.ServiceAccountInput{Name: "deploy"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.RoleBindings().Create(ctx, admin.RoleBindingInput{Role: role.RealmOwner, PrincipalType: "service_account", PrincipalId: sa.Id}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.WorkloadIdentityBindings(p.Id).Create(ctx, admin.WorkloadIdentityBindingInput{ServiceAccountId: sa.Id,
		Conditions: []admin.WorkloadIdentityCondition{{Claim: "/repository", Equals: new("acme/app")}}}); err != nil {
		t.Fatal(err)
	}
	ci := newSDK(t, base, admin.WorkloadIdentity("", func(context.Context) (string, error) { return plat.token(t, l.a.deps.Clock.Now(), nil), nil }))
	if _, err := ci.Clients().List(ctx); err != nil {
		t.Fatal(err)
	}
	other := newSDK(t, base, admin.WorkloadIdentity("", func(context.Context) (string, error) {
		return plat.token(t, l.a.deps.Clock.Now(), func(m map[string]any) { m["repository"] = "evil/app" }), nil
	}))
	if _, err := other.Clients().List(ctx); !admin.HasCode(err, "invalid_grant") {
		t.Fatalf("other repository: %v", err)
	}
}
