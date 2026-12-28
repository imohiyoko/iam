// Package feature はフィーチャーの登録と、台帳（installed_features）との突き合わせを行う
// （design.md 11.11、11.12、ADR 0010、0011）。
//
// フィーチャーのパッケージは init で Register を呼ぶ（自己登録）。バイナリに含めるかは
// import するかで決まる（build tag は使わない）。
package feature

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/imohiyoko/iam/shared/port"
)

// 既知のフィーチャー名（design.md 11.0）。名前は台帳に残るため変えない。
const (
	Org                 = "org"
	Warnings            = "warnings"
	ResourceScopedAuthz = "resource_scoped_authz"
	Password            = "password"
	Quota               = "quota"
	OrgLoginPolicy      = "org_login_policy"
	MultiRealm          = "multi_realm"
	ServiceAccounts     = "service_accounts"
	OrgManagedUsers     = "org_managed_users"
	OrgHierarchy        = "org_hierarchy"
	NestedGroups        = "nested_groups"
	AccountMerge        = "account_merge"
	CustomAttributes    = "custom_attributes"
	FlowHooks           = "flow_hooks"
	TokenExchange       = "token_exchange"
	Impersonation       = "impersonation"
	PasskeyAttestation  = "passkey_attestation"
	HOTP                = "hotp"
	OrgAuditLog         = "org_audit_log"
	EventSubscriptions  = "event_subscriptions"
	DeviceFlow          = "device_flow"
	OIDCLogout          = "oidc_logout"
	ACR                 = "acr"
	SAML                = "saml"
	X509                = "x509"
	LDAP                = "ldap"
	SMSOTP              = "sms_otp"
	PushAuth            = "push_auth"
	// ADR 0105。
	AccountLockout    = "account_lockout"
	DeviceRecognition = "device_recognition"
	LoginRisk         = "login_risk"
	BotProtection     = "bot_protection"
	// ADR 0107。
	Kerberos = "kerberos"
	// PersonalAccessTokens は本人の Personal Access Token（ADR 0109）。
	PersonalAccessTokens = "personal_access_tokens"
	// ADR 0108。
	OpenID4VP = "openid4vp"
	// WSFed は WS-Federation のパッシブ要求者プロファイル（iam が IdP。ADR 0110）。
	WSFed = "wsfed"
	// DPoP は DPoP（RFC 9449）の送信者制約トークン、MTLSClientAuth は OAuth の mTLS（RFC 8705）の連携先の認証と
	// 証明書に結び付けたトークン（ADR 0113）。
	DPoP           = "dpop"
	MTLSClientAuth = "mtls_client_auth"
	// CIBA は OpenID Connect Client-Initiated Backchannel Authentication（ADR 0114）。
	CIBA = "ciba"
	// SAMLIdP は SAML 2.0 の IdP（iam が IdP。ADR 0115）。
	SAMLIdP = "saml_idp"
	// PAR は Pushed Authorization Requests（RFC 9126。ADR 0112）。
	PAR = "par"
	// ResourceIndicators は自前の API（リソースサーバー）向けのトークン（RFC 8707。ADR 0112）。
	ResourceIndicators = "resource_indicators"
	// FAPI2 は FAPI 2.0 Security Profile を連携先・realm の単位で強いる（ADR 0117）。
	FAPI2 = "fapi2"
	// WorkloadIdentity は Workload Identity Federation（外部の JWT をサービスアカウントのトークンに替える。ADR 0116）。
	WorkloadIdentity = "workload_identity"
	// OpenID4VCI は OpenID for Verifiable Credential Issuance 1.0 の発行者（ADR 0119）。
	OpenID4VCI = "openid4vci"
	// SSFTransmitter と SSFReceiver は OpenID Shared Signals Framework（CAEP・RISC）の送信側と受信側（ADR 0118）。
	SSFTransmitter = "ssf_transmitter"
	SSFReceiver    = "ssf_receiver"
	// SCIM は Org の人事システムから、従業員の入社・異動・退職を SCIM 2.0 で受ける（ADR 0137）。
	SCIM = "scim"
	// AccessReview は Org の管理者による、付与と Group の所属の棚卸し（ADR 0139）。
	AccessReview = "access_review"
	// OrgServiceAccounts は Org の管理者による、その Org のサービスアカウントの管理（ADR 0141）。
	OrgServiceAccounts = "org_service_accounts"
	// PublicClientCredentials はサービスアカウントの client credentials を公開の /oauth2/token でも受ける（ADR 0146）。
	PublicClientCredentials = "public_client_credentials"
	// APIKeyIntrospection はサービスアカウントの API キーをイントロスペクション（RFC 7662）で確かめられるようにする（ADR 0120）。
	APIKeyIntrospection = "api_key_introspection" // #nosec G101 -- フィーチャーの名前で、秘密ではない
	// RS256 は ID トークン・Logout Token の RS256 の署名を連携先ごとに選べるようにする（ADR 0122）。
	RS256 = "rs256"
	// JWTAccessTokens はアクセストークンを連携先ごとに JWT（RFC 9068）で出せるようにする（ADR 0123）。
	JWTAccessTokens = "jwt_access_tokens"
	// UserImport は他の認証基盤の利用者をパスワードのハッシュごと取り込めるようにする（ADR 0154）。
	UserImport = "user_import"
	// FormPost は認可応答の response_mode=form_post（OAuth 2.0 Form Post Response Mode）を受けるようにする（ADR 0124）。
	FormPost = "form_post"
	// OfflineAccess は offline_access のスコープで、ログインの系列から切り離した認可（リフレッシュトークン）を出せるようにする（ADR 0126）。
	OfflineAccess = "offline_access"
	// StandardClaims はカスタム属性を OIDC の標準クレーム（profile・phone・address のスコープ）に対応付ける（ADR 0127）。
	StandardClaims = "standard_claims"
	// SessionBinding はログインの後のセッションの端末・接続元の変化を見て、乗っ取りの兆候を見つける（ADR 0128）。
	SessionBinding = "session_binding"
	// AccessHistory は本人に見せるアクセス履歴（ログイン・サービスの利用・兆候を地域・回線・ブラウザ付きで）を監査ログから作る（ADR 0132）。
	AccessHistory = "access_history"
	// Entitlements は課金のプラン・利用権・シートの割り当てと、その判定（IAM の外の領域。ADR 0131）。
	Entitlements = "entitlements"
	// TakeoverResponse は本人が乗っ取りに気づいたときに、相手の系列を切り、端末を締め出し、相手が足したものを戻せるようにする（ADR 0133）。
	TakeoverResponse = "takeover_response"
	// AdminConsole は運営者の画面。管理のリスナーで OIDC クライアント（BFF）としてログインし、管理 API を中継する（ADR 0144、0145）。
	AdminConsole = "admin_console"
	// Terms は規約・プライバシーポリシーなどの版と、本人の同意の記録（ADR 0158）。
	Terms = "terms"
	// DataExport は本人のデータの書き出し（ADR 0160）。
	DataExport = "data_export"
)

// Feature はバイナリに含まれるフィーチャーの宣言。
type Feature struct {
	Name           string
	DataVersion    int      // データ形式のバージョン。前進のみ
	Requires       []string // 依存するフィーチャー
	DefaultEnabled bool     // 設定で指定がないときに有効にするか
}

var (
	mu       sync.Mutex
	registry = map[string]Feature{}
)

// Register はフィーチャーを登録する。フィーチャーのパッケージの init から呼ぶ。
func Register(f Feature) {
	mu.Lock()
	defer mu.Unlock()
	if f.Name == "" || f.DataVersion < 1 {
		panic("feature: invalid registration: " + f.Name)
	}
	if _, dup := registry[f.Name]; dup {
		panic("feature: duplicate registration: " + f.Name)
	}
	registry[f.Name] = f
}

// Registered はバイナリに含まれるフィーチャーを名前順に返す。
func Registered() []Feature {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Feature, 0, len(registry))
	for _, f := range registry {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ErrLedgerMismatch は台帳とバイナリの構成が合わず、起動できないことを表す。
var ErrLedgerMismatch = errors.New("feature: ledger does not match binary")

// CheckBuild はバイナリの構成そのものの整合（依存の欠落）を確かめる。
func CheckBuild(binary []Feature) error {
	have := map[string]bool{}
	for _, f := range binary {
		have[f.Name] = true
	}
	var problems []string
	for _, f := range binary {
		for _, r := range f.Requires {
			if !have[r] {
				problems = append(problems, fmt.Sprintf("%s requires %s, which is not in the binary", f.Name, r))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("feature: invalid build: %s", strings.Join(problems, "; "))
	}
	return nil
}

// Plan は起動時の判定の結果。
type Plan struct {
	// Active は実際に動かすフィーチャー（含まれる・設定で有効・台帳で active が揃ったもの）。
	Active []string
	// Warnings は起動は続けるが知らせるべきこと（設定で有効だが台帳で未有効化など）。
	Warnings []string
}

// IsActive は name が動いているかを返す。
func (p Plan) IsActive(name string) bool { return slices.Contains(p.Active, name) }

// Resolve は台帳・バイナリ・設定を突き合わせる（design.md 11.12 の表）。
//
//	台帳に記録あり・バイナリに無い            → 拒否
//	台帳に記録なし・バイナリに有る            → 起動（無効のまま）
//	active だがデータ形式が古い / 新しすぎる → 拒否
//
// enabled は設定で有効にしたフィーチャー名。nil なら各フィーチャーの DefaultEnabled に従う。
func Resolve(ledger []port.FeatureRecord, binary []Feature, enabled []string) (Plan, error) {
	if err := CheckBuild(binary); err != nil {
		return Plan{}, err
	}
	bin := map[string]Feature{}
	for _, f := range binary {
		bin[f.Name] = f
	}
	led := map[string]port.FeatureRecord{}
	var problems []string
	for _, r := range ledger {
		led[r.Feature] = r
		f, ok := bin[r.Feature]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s is recorded in the ledger (%s) but not included in this binary", r.Feature, r.State))
			continue
		}
		if r.State == port.FeatureActive && r.DataVersion != f.DataVersion {
			problems = append(problems, fmt.Sprintf("%s data version %d does not match binary (%d)", r.Feature, r.DataVersion, f.DataVersion))
		}
		if r.State != port.FeatureActive && r.State != port.FeatureEnabling && r.State != port.FeatureDisabling {
			// 未知の状態は扱えない（fail-closed）。
			problems = append(problems, fmt.Sprintf("%s has unknown ledger state %q", r.Feature, r.State))
		}
	}
	if len(problems) > 0 {
		return Plan{}, fmt.Errorf("%w: %s", ErrLedgerMismatch, strings.Join(problems, "; "))
	}

	want := map[string]bool{}
	if enabled == nil {
		for _, f := range binary {
			want[f.Name] = f.DefaultEnabled
		}
	} else {
		for _, n := range enabled {
			if _, ok := bin[n]; !ok {
				return Plan{}, fmt.Errorf("feature: %s is enabled in config but not included in this binary", n)
			}
			want[n] = true
		}
	}

	plan := Plan{Active: []string{}}
	for _, f := range binary {
		r, recorded := led[f.Name]
		switch {
		case want[f.Name] && recorded && r.State == port.FeatureActive:
			plan.Active = append(plan.Active, f.Name)
		case want[f.Name]:
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s is enabled in config but not active in the ledger; run `iam features enable %s`", f.Name, f.Name))
		case recorded && r.State == port.FeatureActive:
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s is active in the ledger but disabled in config; it will not run", f.Name))
		}
	}
	// 依存先が動いていないものは動かさない。
	for changed := true; changed; {
		changed = false
		for i := 0; i < len(plan.Active); i++ {
			f := bin[plan.Active[i]]
			for _, r := range f.Requires {
				if !plan.IsActive(r) {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s requires %s, which is not active; it will not run", f.Name, r))
					plan.Active = slices.Delete(plan.Active, i, i+1)
					i--
					changed = true
					break
				}
			}
		}
	}
	return plan, nil
}

// Change は今のバイナリから次のバイナリへの変更の見積もり（`iam features plan`。11.12）。
type Change struct {
	Added, Removed []string
	// Problems は次のバイナリが起動を拒否する理由と、先に行うこと。空なら配ってよい。
	Problems []string
	// Steps は配った後に行うこと・知っておくこと。
	Steps []string
}

// PlanChange は台帳と設定に照らして、next のバイナリに入れ替えたときの影響を見積もる。
// enabled は設定で有効にしたフィーチャー名（nil なら各フィーチャーの既定）。
func PlanChange(ledger []port.FeatureRecord, current, next []Feature, enabled []string) Change {
	var c Change
	has := func(fs []Feature, n string) (Feature, bool) {
		i := slices.IndexFunc(fs, func(f Feature) bool { return f.Name == n })
		if i < 0 {
			return Feature{}, false
		}
		return fs[i], true
	}
	for _, f := range next {
		if _, ok := has(current, f.Name); !ok {
			c.Added = append(c.Added, f.Name)
		}
	}
	for _, f := range current {
		if _, ok := has(next, f.Name); !ok {
			c.Removed = append(c.Removed, f.Name)
		}
	}
	if err := CheckBuild(next); err != nil {
		c.Problems = append(c.Problems, err.Error())
	}
	recorded := map[string]port.FeatureRecord{}
	for _, r := range ledger {
		recorded[r.Feature] = r
		f, ok := has(next, r.Feature)
		switch {
		case !ok:
			c.Problems = append(c.Problems, fmt.Sprintf("%s is %s in the ledger but not in the new binary: run `iam features disable %s` (with -purge if it keeps data) before deploying", r.Feature, r.State, r.Feature))
		case r.State == port.FeatureActive && r.DataVersion > f.DataVersion:
			c.Problems = append(c.Problems, fmt.Sprintf("%s data version %d is newer than the new binary (%d)", r.Feature, r.DataVersion, f.DataVersion))
		case r.State == port.FeatureActive && r.DataVersion < f.DataVersion:
			c.Steps = append(c.Steps, fmt.Sprintf("%s data version changes %d -> %d: the servers refuse to start until the data is migrated", r.Feature, r.DataVersion, f.DataVersion))
		}
	}
	want := map[string]bool{}
	if enabled == nil {
		for _, f := range next {
			want[f.Name] = f.DefaultEnabled
		}
	} else {
		for _, n := range enabled {
			if _, ok := has(next, n); !ok {
				c.Problems = append(c.Problems, fmt.Sprintf("%s is enabled in config but not in the new binary: remove it from `features`", n))
				continue
			}
			want[n] = true
		}
	}
	for _, f := range next {
		if want[f.Name] && recorded[f.Name].State != port.FeatureActive {
			c.Steps = append(c.Steps, fmt.Sprintf("%s is enabled in config but not active: after deploying to all servers, run `iam features enable %s`", f.Name, f.Name))
		}
	}
	return c
}
