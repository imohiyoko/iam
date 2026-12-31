package admin

import (
	"context"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// ConnectionInput は外部の IdP（OIDC・OAuth）への接続の内容。
type ConnectionInput = CreateConnectionJSONBody

// OrgInput は Org の内容。
type OrgInput = CreateOrgJSONBody

// OrgDomainInput は Org のドメインの内容。
type OrgDomainInput = AdminAddOrgDomainJSONBody

// Clients は連携先（OIDC のクライアント）。client_secret は Create と、認証方式を client_secret に変えた Update の応答にだけ入る。
func (a *API) Clients() Resource[ClientInput, Client] {
	return Resource[ClientInput, Client]{api: a, spec: spec{name: "連携先", path: "/v1/admin/clients", list: "clients", id: "client_id", update: http.MethodPut,
		rules: rules{defaults: map[string]any{"id_token_signed_response_alg": "ES256"}, sets: []string{"redirect_uris", "post_logout_redirect_uris"},
			trimmed: []string{"name"}, normalize: normalizeClient}}}
}

// Roles は独自のロール。List には、付与できる組み込みのロールも入る（Builtin が true）。
func (a *API) Roles() Resource[RoleInput, Role] {
	return Resource[RoleInput, Role]{api: a, spec: spec{name: "ロール", path: "/v1/admin/roles", list: "roles", id: "id", noGet: true, update: http.MethodPut,
		rules: rules{sets: []string{"permissions"}, trimmed: []string{"name"}}}}
}

// RoleBindings はロールの付与。変更の口が無いので、変えるときは作り直す。
func (a *API) RoleBindings() Resource[RoleBindingInput, RoleBinding] {
	return Resource[RoleBindingInput, RoleBinding]{api: a, spec: spec{name: "ロールの付与", path: "/v1/admin/role-bindings", list: "bindings", id: "id", noGet: true,
		rules: rules{normalize: func(m map[string]any) { pruneCondition(m["condition"]) }}}}
}

// Groups は realm の Group。
func (a *API) Groups() Resource[GroupInput, Group] {
	return Resource[GroupInput, Group]{api: a, spec: spec{name: "Group", path: "/v1/admin/groups", list: "groups", id: "id", noGet: true, update: http.MethodPatch,
		rules: rules{trimmed: []string{"name"}}}}
}

// GroupMembers は groupID の Group に直接入っている人・サービスアカウント・Group。
func (a *API) GroupMembers(ctx context.Context, groupID string) ([]GroupMember, error) {
	if err := check(groupID); err != nil {
		return nil, err
	}
	var out GroupMembers
	err := a.Do(ctx, http.MethodGet, "/v1/admin/groups/"+groupID+"/members", nil, &out)
	return out.Members, err
}

// AddGroupMember は groupID の Group に m を入れる。もう入っていれば（期間が違っても）`member_exists` のエラーになる。
func (a *API) AddGroupMember(ctx context.Context, groupID string, m GroupMemberInput) error {
	if err := check(groupID); err != nil {
		return err
	}
	return a.Do(ctx, http.MethodPost, "/v1/admin/groups/"+groupID+"/members", m, nil)
}

// RemoveGroupMember は groupID の Group から外す。既に入っていなければ何もせず nil を返す。
func (a *API) RemoveGroupMember(ctx context.Context, groupID, principalType, principalID string) error {
	if err := check(groupID); err != nil {
		return err
	}
	err := a.Do(ctx, http.MethodPost, "/v1/admin/groups/"+groupID+"/members:remove", GroupMemberInput{PrincipalType: principalType, PrincipalId: principalID}, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// Orgs は会社（Org）。名前と持ち主は、作った後は管理 API で変えられない。
// Delete は削除の予約で、猶予の期間が過ぎるまでは Get で取れる（`deletion_scheduled_at` が入る）。
func (a *API) Orgs() Resource[OrgInput, Org] {
	return Resource[OrgInput, Org]{api: a, spec: spec{name: "Org", path: "/v1/admin/orgs", list: "orgs", id: "id", deleting: "deletion_scheduled",
		rules:   rules{writeOnly: []string{"owner_id"}, trimmed: []string{"name"}},
		gone:    func(m map[string]any) bool { return m["deleted_at"] != nil },
		pending: func(m map[string]any) bool { return m["deletion_scheduled_at"] != nil }}}
}

// OrgDomains は orgID の Org のドメイン。所有の証明（DNS の TXT）は、応答の txt_name・txt_value を置いてから Do で `:verify` を呼ぶ。
func (a *API) OrgDomains(orgID string) Resource[OrgDomainInput, OrgDomain] {
	return Resource[OrgDomainInput, OrgDomain]{api: a, err: check(orgID),
		spec: spec{name: "Org のドメイン", path: "/v1/admin/orgs/" + orgID + "/domains", list: "domains", id: "id", noGet: true,
			rules: rules{normalize: func(m map[string]any) { tidy(m, "domain", hostname) }}}}
}

// Attributes はカスタム属性の定義。ID は key。
func (a *API) Attributes() Resource[AttributeDefInput, AttributeDef] {
	return Resource[AttributeDefInput, AttributeDef]{api: a, spec: spec{name: "カスタム属性", path: "/v1/admin/attributes", list: "attributes", id: "key",
		noGet: true, update: http.MethodPut, rules: rules{fixed: []string{"key", "type", "encrypted"}, sets: []string{"values"}, normalize: normalizeAttribute}}}
}

// ServiceAccounts はサービスアカウント。変更の口は無い。鍵は [API.NewServiceAccountCredential] で作る。
func (a *API) ServiceAccounts() Resource[ServiceAccountInput, ServiceAccount] {
	return Resource[ServiceAccountInput, ServiceAccount]{api: a, spec: spec{name: "サービスアカウント", path: "/v1/admin/service-accounts", list: "service_accounts", id: "id",
		rules: rules{trimmed: []string{"name"}},
		gone:  func(m map[string]any) bool { return m["deleted"] == true }}}
}

// Connections は外部の IdP への接続。作成と変更は OIDC・OAuth のプリセットだけで、SAML と LDAP は一覧・取得・削除ができる。
//
// client_secret と preset は iam が返さない。client_secret だけを変えたときは Diff に出ないので、Update を直接呼ぶ。
// Delete は、この接続でログインしている人がいると失敗する（結び付けごと消すなら Do で `revoke_identities` を渡す）。
func (a *API) Connections() Resource[ConnectionInput, AdminConnection] {
	return Resource[ConnectionInput, AdminConnection]{api: a, spec: spec{name: "接続", path: "/v1/admin/connections", list: "connections", id: "id", thin: true,
		update: http.MethodPut, rules: rules{fixed: []string{"slug", "preset"}, writeOnly: []string{"client_secret", "preset"}, sets: []string{"redirect_uris"}}}}
}

// EventSubscriptions はイベントの Webhook の購読。Secret は Create の応答にだけ入る。
func (a *API) EventSubscriptions() Resource[EventSubscriptionInput, EventSubscriptionWithSecret] {
	return Resource[EventSubscriptionInput, EventSubscriptionWithSecret]{api: a, spec: spec{name: "イベントの購読", path: "/v1/admin/event-subscriptions",
		list: "subscriptions", id: "id", update: http.MethodPatch,
		rules: rules{defaults: map[string]any{"enabled": true, "pii": "omit", "event_types": []string{}}, sets: []string{"event_types"},
			normalize: func(m map[string]any) { tidy(m, "url", reparsed) }}}}
}

// PermissionCatalogs は連携先の権限のカタログ。ID は prefix。
func (a *API) PermissionCatalogs() Resource[PermissionCatalogCreate, PermissionCatalog] {
	return Resource[PermissionCatalogCreate, PermissionCatalog]{api: a, spec: spec{name: "権限のカタログ", path: "/v1/admin/permission-catalogs", list: "catalogs",
		id: "prefix", update: http.MethodPut, rules: rules{fixed: []string{"prefix"}, sets: []string{"permissions"}, trimmed: []string{"display_name"}, normalize: normalizeCatalog}}}
}

// OAuthResources は、iam のトークンを受ける自前の API（リソースサーバー）。
func (a *API) OAuthResources() Resource[OAuthResourceInput, OAuthResource] {
	return Resource[OAuthResourceInput, OAuthResource]{api: a, spec: spec{name: "リソース", path: "/v1/admin/oauth/resources", list: "resources", id: "id",
		update: http.MethodPut, rules: rules{sets: []string{"scopes", "clients", "service_accounts", "introspection_clients"}, trimmed: []string{"name"}}}}
}

// SAMLServiceProviders は、iam を IdP として使う SAML の SP。
func (a *API) SAMLServiceProviders() Resource[SAMLServiceProviderInput, SAMLServiceProvider] {
	return Resource[SAMLServiceProviderInput, SAMLServiceProvider]{api: a, spec: spec{name: "SAML の SP", path: "/v1/admin/saml/service-providers",
		list: "service_providers", id: "id", update: http.MethodPut,
		rules: rules{defaults: map[string]any{"sign_assertion": true, "assertion_lifetime": 300, "signing_alg": "ES256"}, normalize: normalizeSAML}}}
}

// WSFedRelyingParties は WS-Federation の RP。
func (a *API) WSFedRelyingParties() Resource[WSFedRelyingPartyInput, WSFedRelyingParty] {
	return Resource[WSFedRelyingPartyInput, WSFedRelyingParty]{api: a, spec: spec{name: "WS-Federation の RP", path: "/v1/admin/wsfed/relying-parties",
		list: "relying_parties", id: "id", update: http.MethodPut,
		rules: rules{defaults: map[string]any{"token_type": "saml11", "token_lifetime": 3600, "signing_alg": "ES256",
			"claims": []WSFedClaim{{Source: "email", Type: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"}}}, keepEmpty: []string{"claims"}}}}
}

// WorkloadIdentityProviders は、サービスアカウントのトークンに替えられる JWT の発行者（CI など）。
func (a *API) WorkloadIdentityProviders() Resource[WorkloadIdentityProviderInput, WorkloadIdentityProvider] {
	return Resource[WorkloadIdentityProviderInput, WorkloadIdentityProvider]{api: a, spec: spec{name: "外部の発行者", path: "/v1/admin/workload-identity/providers",
		list: "providers", id: "id", update: http.MethodPut,
		rules: rules{defaults: map[string]any{"algorithms": []string{"RS256", "ES256"}, "max_token_lifetime": 3600}, sets: []string{"audiences", "algorithms"},
			trimmed: []string{"name"}}}}
}

// WorkloadIdentityBindings は、providerID の発行者の JWT とサービスアカウントの結び付け。変更の口は無い。
func (a *API) WorkloadIdentityBindings(providerID string) Resource[WorkloadIdentityBindingInput, WorkloadIdentityBinding] {
	return Resource[WorkloadIdentityBindingInput, WorkloadIdentityBinding]{api: a, err: check(providerID),
		spec: spec{name: "外部の発行者の結び付け", path: "/v1/admin/workload-identity/providers/" + providerID + "/bindings", list: "bindings", id: "id", noGet: true}}
}

// Realms は realm（既定の realm の管理 API だけ）。Update と Diff は、省いた項目を「今のまま」とみなす。既定の realm は設定ファイルで変える。
// 削除の口は無い。
func (a *API) Realms() Resource[RealmInput, Realm] {
	return Resource[RealmInput, Realm]{api: a, spec: spec{name: "realm", path: "/v1/admin/realms", list: "realms", id: "id", update: http.MethodPatch, noDelete: true,
		rules: rules{partial: true, merged: []string{"settings", "settings.quota_count"}, fixed: []string{"slug"}, normalize: normalizeRealm,
			sets: []string{"settings.verified_via", "settings.declared_context_clients", "settings.disabled_methods"}}}}
}

// OrgSettings は orgID の Org の設定（セッションの寿命、ログインポリシーなど）。
//
// iam は、全員が SSO で入れると分かったときに `require_sso` を自動でオンにする（ADR 0153）。省くとオフに戻すことになるので、
// ログインポリシーを書くなら `require_sso` も書く。
func (a *API) OrgSettings(orgID string) Setting[OrgSettings, OrgSettingsView] {
	return Setting[OrgSettings, OrgSettingsView]{api: a, err: check(orgID), name: "Org の設定", path: "/v1/admin/orgs/" + orgID + "/settings", view: "settings",
		rules: rules{normalize: normalizeOrgSettings}}
}

// AppAccess は、連携先を使える Org・Group・人の絞り込み。id は連携先の ID（kind が client なら client_id）。
//
// 絞っていなければ（全員が使える）、Get は [IsNotFound] のエラーを返す。3 つとも空の設定は「だれも使えない」で、絞っていないのとは違う。
// Orgs・Groups・Users は nil にせず、使わないものは空のスライスにする。絞り込みをやめるのは Reset。
func (a *API) AppAccess(kind AppKind, id string) Setting[AppAccessInput, AppAccess] {
	s := Setting[AppAccessInput, AppAccess]{api: a, err: check(string(kind), id), name: "使える人の絞り込み", path: "/v1/admin/app-access/" + string(kind) + "/" + id,
		reset: true, rules: rules{sets: []string{"orgs", "groups", "users"}}}
	s.get = func(ctx context.Context) (AppAccess, error) {
		var out AppAccess
		if err := a.Do(ctx, http.MethodGet, s.path, nil, &out); err != nil {
			return out, err
		}
		if !out.Restricted {
			return AppAccess{}, missing(s.path)
		}
		return out, nil
	}
	return s
}

// ActionNamespace は、操作の名前空間に求める認証の強さとリスクの境界。設定していなければ空の内容を返す。
func (a *API) ActionNamespace(name string) Setting[ActionNamespaceInput, ActionNamespace] {
	return Setting[ActionNamespaceInput, ActionNamespace]{api: a, err: check(name), name: "操作の名前空間", path: "/v1/admin/action-namespaces/" + name,
		rules: rules{normalize: pruneRequirements}}
}

// RiskType はリスクの種類。取得は一覧から探し、無ければ [IsNotFound] のエラーを返す。
func (a *API) RiskType(name string) Setting[RiskTypeInput, RiskType] {
	s := Setting[RiskTypeInput, RiskType]{api: a, err: check(name), name: "リスクの種類", path: "/v1/admin/risk-types/" + name,
		rules: rules{partial: true}}
	s.get = func(ctx context.Context) (RiskType, error) {
		var out struct {
			RiskTypes []RiskType `json:"risk_types"`
		}
		if err := a.Do(ctx, http.MethodGet, "/v1/admin/risk-types", nil, &out); err != nil {
			return RiskType{}, err
		}
		for _, t := range out.RiskTypes {
			if t.Name == name {
				return t, nil
			}
		}
		return RiskType{}, missing(s.path)
	}
	return s
}

// PersonalAccessTokenPolicy は Personal Access Token のポリシー。
func (a *API) PersonalAccessTokenPolicy() Setting[PersonalAccessTokenPolicyInput, PersonalAccessTokenPolicy] {
	return Setting[PersonalAccessTokenPolicyInput, PersonalAccessTokenPolicy]{api: a, name: "Personal Access Token のポリシー",
		path: "/v1/admin/personal-access-token-policy", rules: rules{sets: []string{"allowed_scopes"}}}
}

// TokenExchange は、clientID の連携先に許す Token Exchange。
func (a *API) TokenExchange(clientID string) Setting[TokenExchangePolicy, TokenExchangePolicy] {
	return Setting[TokenExchangePolicy, TokenExchangePolicy]{api: a, err: check(clientID), name: "Token Exchange",
		path: "/v1/admin/clients/" + clientID + "/token-exchange", rules: rules{sets: []string{"audiences", "subject_clients"}}}
}

// ServiceAccountCredentials は、serviceAccountID のサービスアカウントの鍵。変更の口は無い。Secret は Create の応答にだけ入る。
// Delete は無効化で、無効化したものは一覧に出さない。
func (a *API) ServiceAccountCredentials(serviceAccountID string) Resource[ServiceAccountCredentialInput, ServiceAccountCredential] {
	return Resource[ServiceAccountCredentialInput, ServiceAccountCredential]{api: a, err: check(serviceAccountID),
		spec: spec{name: "サービスアカウントの鍵", path: "/v1/admin/service-accounts/" + serviceAccountID + "/credentials", list: "credentials", id: "id",
			noGet: true, remove: "revoke", gone: func(m map[string]any) bool { return m["revoked_at"] != nil }}}
}

// NewServiceAccountCredential は、サービスアカウントの鍵を作る。Secret はこの応答にだけ入る。
func (a *API) NewServiceAccountCredential(ctx context.Context, serviceAccountID string, in ServiceAccountCredentialInput) (ServiceAccountCredential, error) {
	var out ServiceAccountCredential
	if err := check(serviceAccountID); err != nil {
		return out, err
	}
	err := a.Do(ctx, http.MethodPost, "/v1/admin/service-accounts/"+serviceAccountID+"/credentials", in, &out)
	return out, err
}

// RevokeServiceAccountCredential は、サービスアカウントの鍵を使えなくする。既に無ければ何もせず nil を返す。
func (a *API) RevokeServiceAccountCredential(ctx context.Context, serviceAccountID, credentialID string) error {
	if err := errors.Join(check(serviceAccountID), check(credentialID)); err != nil {
		return err
	}
	err := a.Do(ctx, http.MethodPost, "/v1/admin/service-accounts/"+serviceAccountID+"/credentials/"+credentialID+":revoke", nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

func normalizeClient(m map[string]any) {
	if canonical(m["frontchannel_logout_uri"], false) == nil { // URI が無ければ、iam は false にする
		delete(m, "frontchannel_logout_session_required")
	}
}

// reparsed は、URL を iam が保存する書き方（net/url で読んで書き直したもの）にそろえる。
func reparsed(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	return u.String()
}

func normalizeAttribute(m map[string]any) {
	if m["type"] == "string" {
		fill(m, "max_length", 256.0)
	}
}

// pruneCondition は、条件の木（ADR 0084）から、iam が保存しない空の項目を除く。
func pruneCondition(v any) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for _, k := range []string{"all", "any"} {
		each(m, k, func(c map[string]any) { pruneCondition(c) })
	}
	prune(m)
}

func pruneRequirements(m map[string]any) {
	rs, _ := m["requirements"].(map[string]any)
	for _, c := range rs {
		pruneCondition(c)
	}
}

// prune は空の項目を除く。
func prune(m map[string]any) {
	maps.DeleteFunc(m, func(_ string, v any) bool { return canonical(v, false) == nil })
}

func normalizePasskeyPolicy(v any) {
	if m, ok := v.(map[string]any); ok {
		tidy(m, "allowed_aaguids", strings.ToLower)
		tidy(m, "denied_aaguids", strings.ToLower)
		prune(m)
	}
}

func normalizeOrgSettings(m map[string]any) {
	pruneRequirements(m)
	p, ok := m["login_policy"].(map[string]any)
	if !ok {
		return
	}
	normalizePasskeyPolicy(p["passkey"])
	tidy(p, "membership_email_domains", func(s string) string { return strings.ToLower(strings.TrimSpace(s)) })
	tidy(p, "ip_allowlist", network)
	prune(p)
}

func normalizeRealm(m map[string]any) {
	if s, ok := m["settings"].(map[string]any); ok {
		normalizePasskeyPolicy(s["passkey_policy"])
	}
	// 最初のホスト名が issuer になるので、順番は変えない。
	if l, ok := m["hosts"].([]any); ok {
		for i, h := range l {
			if h, ok := h.(string); ok {
				l[i] = hostname(h)
			}
		}
	}
}

// tidy は、m[k] の文字列（配列なら要素ごと）を f でそろえる。配列は並べ替え、重複を除く。
func tidy(m map[string]any, k string, f func(string) string) {
	switch v := m[k].(type) {
	case string:
		m[k] = f(v)
	case []any:
		for i, e := range v {
			if s, ok := e.(string); ok {
				v[i] = f(s)
			}
		}
		if c := canonical(v, true); c != nil {
			m[k] = c
		}
	}
}

func hostname(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// network は、CIDR のホストの部分を 0 にし、IPv4-mapped の IPv6 を IPv4 に直す。
func network(s string) string {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return s
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked().String()
}

func normalizeCatalog(m map[string]any) {
	each(m, "permissions", func(p map[string]any) {
		if p["description"] == "" {
			delete(p, "description")
		}
	})
}

func normalizeSAML(m map[string]any) {
	each(m, "acs", func(e map[string]any) {
		fill(e, "binding", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST")
		fill(e, "index", 0.0)
		fill(e, "default", false)
	})
	each(m, "slo", func(e map[string]any) { // iam は使わず、返さない
		delete(e, "index")
		delete(e, "default")
	})
	each(m, "attributes", func(e map[string]any) {
		fill(e, "name_format", "urn:oasis:names:tc:SAML:2.0:attrname-format:uri")
		if e["friendly_name"] == "" {
			delete(e, "friendly_name")
		}
	})
	fill(m, "name_id_format", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
	switch m["name_id_format"] {
	case "urn:oasis:names:tc:SAML:2.0:nameid-format:transient":
		delete(m, "name_id_source")
	case "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress":
		fill(m, "name_id_source", "email")
	default:
		fill(m, "name_id_source", "user_id")
	}
	if c, ok := m["encryption_certificate"].(string); ok {
		m["encryption_certificate"] = certificate(c)
	}
	if l, ok := m["signing_certificates"].([]any); ok {
		for i, c := range l {
			if c, ok := c.(string); ok {
				l[i] = certificate(c)
			}
		}
	}
}

// certificate は、PEM と途中で改行した Base64 を、iam が返す 1 行の Base64 にそろえる。
func certificate(s string) string {
	if b, _ := pem.Decode([]byte(strings.TrimSpace(s))); b != nil {
		return base64.StdEncoding.EncodeToString(b.Bytes)
	}
	return strings.Join(strings.Fields(s), "")
}
