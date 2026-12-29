// Package config は設定ファイル（YAML）を読む（design.md 2.8）。
//
// 起動時に決まるもの（アダプタ、フィーチャー、サーバーの既定値、realm・Org が設定できる範囲）を置く。
// 実行中に変わるもの（realm、IdP 接続、Org のポリシー）は Storage に置き、管理 API で変える。
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.yaml.in/yaml/v3"

	"github.com/imohiyoko/iam/authn/method/passkey/attestation"
	"github.com/imohiyoko/iam/authn/warning"
	"github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/settings"
)

// Config は設定ファイルの全体。
type Config struct {
	// Dev は開発モード。開発専用のアダプタ（notifier の dev など）を使えるようにする。本番では false。
	Dev bool `yaml:"dev"`

	Server    Server  `yaml:"server"`
	Storage   Adapter `yaml:"storage"`
	Ephemeral Adapter `yaml:"ephemeral"`
	KeyStore  Adapter `yaml:"keystore"`
	EventSink Adapter `yaml:"event_sink"`
	Notifier  Adapter `yaml:"notifier"`
	// BreachCheck は漏洩済みパスワードの確認（フィーチャー password。design.md 4.1）。driver が空なら確認しない。
	BreachCheck Adapter `yaml:"breach_check"`
	// FIDOMDS は FIDO Metadata Service の BLOB の取得（フィーチャー passkey_attestation。ADR 0096）。driver が空なら
	// MDS を読まない（設定した信頼の起点だけで確かめる）。
	FIDOMDS Adapter `yaml:"fido_mds"`
	// SMSSender は SMS・音声のコードの送信（フィーチャー sms_otp。ADR 0104）。フィーチャーが動いていて driver が空なら起動しない。
	SMSSender Adapter `yaml:"sms_sender"`
	// PushSender は本人の端末へのプッシュの送信（フィーチャー push_auth。ADR 0104）。
	PushSender Adapter `yaml:"push_sender"`
	// GeoIP は接続元の場所を引く（フィーチャー login_risk。ADR 0105）。driver が空なら ip のリスクを評価しない。
	GeoIP Adapter `yaml:"geoip"`
	// BotCheck はボットの確認のトークンを確かめる（フィーチャー bot_protection。ADR 0105）。フィーチャーが動いていれば必須。
	BotCheck Adapter `yaml:"bot_check"`

	// Features は有効にするフィーチャー名。省略すると各フィーチャーの既定に従う。
	Features *[]string `yaml:"features"`

	// Realm は最初の realm（複数 realm がオフなら唯一の realm）。
	Realm Realm `yaml:"realm"`

	// Security はホスト先が決める既定値と、realm・Org が設定できる範囲（design.md 2.8）。
	Security Security `yaml:"security"`

	Outbox Outbox `yaml:"outbox"`

	// OrgDomains は証明済みのドメインの確かめ直し（フィーチャー org_managed_users。ADR 0087）。
	OrgDomains OrgDomains `yaml:"org_domains"`

	// Entitlements は課金のプラン・利用権・シート（フィーチャー entitlements。ADR 0131）。
	Entitlements Entitlements `yaml:"entitlements"`

	// IDs は採番の方式（ADR 0045）。
	IDs IDs `yaml:"ids"`

	// Passkey は passkey（WebAuthn）の Relying Party（design.md 2.5）。
	Passkey Passkey `yaml:"passkey"`

	// OIDC は OIDC Provider（design.md 5.1、9.3）。issuer は server.public_url。
	OIDC OIDC `yaml:"oidc"`

	// ServiceAccounts は汎用サービスアカウント（フィーチャー service_accounts。ADR 0074）。
	ServiceAccounts ServiceAccounts `yaml:"service_accounts"`

	// PersonalAccessTokens は本人の Personal Access Token（フィーチャー personal_access_tokens。ADR 0109）。
	PersonalAccessTokens PersonalAccessTokens `yaml:"personal_access_tokens"`

	// Authz は認可の判定の API（design.md 4.5）。
	Authz Authz `yaml:"authz"`

	// Hooks はフロー フック（フィーチャー flow_hooks。design.md 11.8、ADR 0081）。キーはフックの名前。
	Hooks map[string]Hook `yaml:"hooks"`

	// Methods は認証方式のプラグインの設定（methods.<方式>。ADR 0103、0104）。キーは方式の名前で、中身は方式が読む
	// （port.MethodSetup の Decode）。知らない項目は起動を止める。
	Methods map[string]yaml.Node `yaml:"methods"`
}

// MethodSettings は方式の名前の設定の読み手（port.MethodSetup の Decode）。知らない項目はエラー。設定が無ければ何もしない。
func (c Config) MethodSettings(name string) func(any) error {
	n, ok := c.Methods[name]
	if !ok {
		return func(any) error { return nil }
	}
	return func(v any) error {
		// yaml.Node.Decode は知らない項目を確かめないので、いったん YAML に戻して KnownFields で読む。
		b, err := yaml.Marshal(&n)
		if err != nil {
			return err
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("methods.%s: %w", name, err)
		}
		return nil
	}
}

// Hook は1つのフロー フック。url が無ければ、組み込む側が Go のインターフェース（app.Deps.Hooks）で渡す。
type Hook struct {
	// URL は Webhook の宛先（https。dev: true のときだけ http）。
	URL string `yaml:"url"`
	// SecretEnv は署名の秘密（32 バイト以上）を持つ環境変数の名前。読んだ後に消す。
	SecretEnv string `yaml:"secret_env"`
	// Timeout は呼び出しのタイムアウト（5 秒以下）。省略すると 2 秒。
	Timeout Duration `yaml:"timeout"`
	// FailOpen は失敗（タイムアウト・誤った応答）のときに通すか。既定は止める（fail-closed）。
	FailOpen bool `yaml:"fail_open"`
}

// ServiceAccounts はサービスアカウントの設定。
type ServiceAccounts struct {
	// TokenTTL は client credentials で発行するアクセストークンの寿命（1 時間以下）。
	TokenTTL Duration `yaml:"token_ttl"`
	// MaxPerOrg は Org の管理者が、1 つの Org に作れるサービスアカウントの数の上限（1〜1000。フィーチャー org_service_accounts。ADR 0141）。
	// 数えるのは削除していないものすべて。運営者は管理 API でこれを越えて作れる。
	MaxPerOrg int `yaml:"max_per_org"`
}

// Authz は認可の判定の API の設定。
type Authz struct {
	// BatchCheckMax は 1 回の batch check（/v1/admin/authz:batch-check）で受ける判定の数の上限（1〜1000）。
	BatchCheckMax int `yaml:"batch_check_max"`
}

// PersonalAccessTokens は本人の Personal Access Token のホスト先の設定（ADR 0109）。
type PersonalAccessTokens struct {
	// MaxPerUser はユーザーごとの有効な（取り消しておらず期限の内の）トークンの上限（1〜1000）。
	MaxPerUser int `yaml:"max_per_user"`
	// MaxLifetime はトークンの寿命の上限（0 なら上限なし）。realm のポリシーはこれより長くできない。
	MaxLifetime Duration `yaml:"max_lifetime"`
}

// OIDC は OIDC Provider のトークンと鍵の設定。
type OIDC struct {
	// CodeTTL は認可コードの寿命。
	CodeTTL Duration `yaml:"code_ttl"`
	// IDTokenTTL は ID トークンの寿命。
	IDTokenTTL Duration `yaml:"id_token_ttl"`
	// AccessTokenTTL は不透明なアクセストークンの寿命（失効はイントロスペクションに validity_max_delay の内に効く）。
	AccessTokenTTL Duration `yaml:"access_token_ttl"`
	// RefreshTokenTTL はリフレッシュトークンのファミリーの寿命（ログインのセッションより長くはならない）。
	RefreshTokenTTL Duration `yaml:"refresh_token_ttl"`
	// OfflineIdleTTL と OfflineMaxTTL は offline_access の認可（ログインの系列から切り離した認可。フィーチャー offline_access。
	// ADR 0126）の、リフレッシュトークンの無操作の期限（使うたびに延びる）と、認可の寿命（延びない）。
	OfflineIdleTTL Duration `yaml:"offline_idle_ttl"`
	OfflineMaxTTL  Duration `yaml:"offline_max_ttl"`
	// RetiredKeyTTL はローテーションで退役した署名鍵を JWKS に残す期間（id_token_ttl より長くする）。
	RetiredKeyTTL Duration `yaml:"retired_key_ttl"`
	// DeviceCodeTTL は Device Authorization Grant の device_code と user_code の寿命（30 分以下。フィーチャー device_flow）。
	DeviceCodeTTL Duration `yaml:"device_code_ttl"`
	// DevicePollInterval は端末のポーリングの最短の間隔（1 秒から 1 分。速すぎれば slow_down で延ばす）。
	DevicePollInterval Duration `yaml:"device_poll_interval"`
	// Impersonation は Token Exchange による運営者のなりすまし（フィーチャー impersonation。ADR 0099）。
	Impersonation Impersonation `yaml:"impersonation"`
	// CIBATTL は CIBA の auth_req_id の期限の上限（10 分以下。requested_expiry はこれより短くするときだけ効く。フィーチャー ciba。
	// ADR 0114）。CIBAPollInterval は連携先のポーリングの最短の間隔（1 秒から 1 分）。
	CIBATTL          Duration `yaml:"ciba_ttl"`
	CIBAPollInterval Duration `yaml:"ciba_poll_interval"`
	// PARRequestURITTL は PAR（RFC 9126）の request_uri の寿命（10 分以下。フィーチャー par。ADR 0112）。
	PARRequestURITTL Duration `yaml:"par_request_uri_ttl"`
	// DPoP は DPoP の証明の確かめ方（フィーチャー dpop。ADR 0113）。
	DPoP DPoP `yaml:"dpop"`
	// MTLS は OAuth の mTLS の連携先の認証（フィーチャー mtls_client_auth。ADR 0113）。
	MTLS OAuthMTLS `yaml:"mtls"`
	// BackchannelLogout は Back-Channel Logout の送り方（ADR 0161）。
	BackchannelLogout BackchannelLogout `yaml:"backchannel_logout"`
}

// BackchannelLogout は連携先の backchannel_logout_uri への送信の設定。
type BackchannelLogout struct {
	// AllowPrivateNetworks は公開でないアドレス（社内・ループバックなど）にも送るか。既定は false（実際につなぐアドレスで断り、
	// プロキシは使わない）。true ならアドレスを確かめず、プロキシの環境変数に従う。
	AllowPrivateNetworks bool `yaml:"allow_private_networks"`
}

// DPoP は DPoP（RFC 9449）の設定。
type DPoP struct {
	// RequireNonce なら iam が DPoP-Nonce で出した nonce を証明に求める（RFC 9449 8）。
	RequireNonce bool `yaml:"require_nonce"`
	// ProofMaxAge は証明の iat の古さの上限（既定 5 分。1 時間以下）。NonceTTL は nonce の寿命（既定 5 分。1 時間以下）。
	ProofMaxAge Duration `yaml:"proof_max_age"`
	NonceTTL    Duration `yaml:"nonce_ttl"`
	// AdminURL は管理 API の外から見た URL（https のオリジン）。証明の htu を比べるのに使う。空なら管理 API では DPoP を受けない
	// （サービスアカウントのトークンを DPoP に結び付けない。結び付けたトークンは通らない）。
	AdminURL string `yaml:"admin_url"`
}

// OAuthMTLS は OAuth の mTLS（RFC 8705）の設定。証明書の受け取りは server.client_certificates（ADR 0103）。
type OAuthMTLS struct {
	// TrustAnchors は tls_client_auth の連携先の証明書を発行する CA（PEM のファイル）。空なら tls_client_auth の連携先は認証できない
	// （self_signed_tls_client_auth は使える）。Intermediates は中間 CA（PEM のファイル）。
	TrustAnchors  []string `yaml:"trust_anchors"`
	Intermediates []string `yaml:"intermediates"`
	// EndpointURL は mTLS の専用の待ち受け（server.client_certificates.mtls_addr）の外から見たオリジン。あれば Discovery に
	// mtls_endpoint_aliases を出す（RFC 8705 5）。
	EndpointURL string `yaml:"endpoint_url"`
}

// Impersonation はなりすましの寿命と step-up の条件。
type Impersonation struct {
	// TokenTTL はなりすましのアクセストークンの寿命（元のアクセストークンの期限より長くはしない）。1時間以下。
	TokenTTL Duration `yaml:"token_ttl"`
	// MaxAuthAge は運営者の直近の認証からの時間の上限（step-up。1時間以下）。
	MaxAuthAge Duration `yaml:"max_auth_age"`
	// MinFactors は運営者の認証の要素の数の下限（0〜3。既定 2）。
	MinFactors int `yaml:"min_factors"`
	// Request は依頼の時間（ADR 0135）。なりすましは承認済みで期限内の依頼があるときだけ許す。
	Request ImpersonationRequest `yaml:"request"`
	// Unconsented は本人の許諾なしの経路（承認の経路 operators。ADR 0135）。
	Unconsented ImpersonationUnconsented `yaml:"unconsented"`
}

// ImpersonationRequest はなりすましの依頼の時間（ADR 0135）。
type ImpersonationRequest struct {
	// PendingTTL は承認待ちの期限（1 時間〜30 日。既定 24 時間）。
	PendingTTL Duration `yaml:"pending_ttl"`
	// WindowDefault・WindowMax は承認済みになってから代理できる時間の既定と上限（1 分〜24 時間。既定 30 分と 2 時間）。
	// 連携先ごとの設定（交換の許可）は、この上限を超えられない。
	WindowDefault Duration `yaml:"window_default"`
	WindowMax     Duration `yaml:"window_max"`
}

// ImpersonationUnconsented は本人の許諾なしの経路（ADR 0135）。
type ImpersonationUnconsented struct {
	// Enabled なら承認の経路 operators の依頼を作れる（既定 false）。
	Enabled bool `yaml:"enabled"`
	// Approvers は依頼者・本人以外の運営者の承認の必須数（0〜3。既定 1）。0 なら依頼を作った時点で承認済みになる。
	Approvers int `yaml:"approvers"`
	// NotifyHoldMax は本人への通知を保留できる最長（0 なら保留しない。1 年以下。既定 90 日）。
	NotifyHoldMax Duration `yaml:"notify_hold_max"`
}

// Passkey は passkey の Relying Party の設定。省略した項目は server.public_url から決める。
// rp_id も public_url も無ければ passkey は使えない。
type Passkey struct {
	// RPID は passkey を結び付けるドメイン（example.com など）。既定は public_url のホスト。
	// 作った後に変えると、登録済みの passkey が使えなくなる。
	RPID   string `yaml:"rp_id"`
	RPName string `yaml:"rp_name"` // 既定は realm.slug
	// Origins は passkey を使う画面の origin。既定は public_url。rp_id のドメインの外の origin は
	// Related Origin Requests（/.well-known/webauthn を rp_id のドメインで返す）で関連付ける。
	Origins []string `yaml:"origins"`
	// Attestation は attestation と認証器のポリシー（フィーチャー passkey_attestation。ADR 0096）。
	Attestation PasskeyAttestation `yaml:"attestation"`
}

// PasskeyAttestation は passkey の attestation のホスト先の段の設定（ADR 0096）。フィーチャーが動いていなければ使わない。
type PasskeyAttestation struct {
	// Conveyance は登録で求める attestation：none（既定）/ indirect / direct / enterprise。enterprise は、ブラウザの
	// 企業向けの設定で rp_id を許可した端末だけが個体を識別できる attestation を返す。
	Conveyance string `yaml:"conveyance"`
	// MetadataRootFile は MDS の BLOB の署名を確かめるルート証明書（PEM）。空なら FIDO Alliance の本番のルート。
	MetadataRootFile string `yaml:"metadata_root_file"`
	// MetadataRefresh は BLOB を読み直す間隔（fido_mds のアダプタを呼ぶ）。既定 24 時間。
	MetadataRefresh Duration `yaml:"metadata_refresh"`
	// TrustedAuthenticators は MDS に無い認証器（社内で配る鍵など）の信頼の起点。
	TrustedAuthenticators []TrustedAuthenticator `yaml:"trusted_authenticators"`
}

// TrustedAuthenticator は設定した信頼の起点。
type TrustedAuthenticator struct {
	AAGUID string `yaml:"aaguid"`
	Name   string `yaml:"name"`
	// RootFiles は attestation の証明書の連なりのルート（PEM。1ファイルに複数でもよい）。
	RootFiles []string `yaml:"root_files"`
}

// KnownConveyance は passkey.attestation.conveyance の値。
var KnownConveyance = []string{"none", "indirect", "direct", "enterprise"}

// PasskeyRP は passkey の Relying Party を既定値で補って返す。使えなければ ok=false。
func (c Config) PasskeyRP() (rpID, rpName string, origins []string, ok bool) {
	rpID, rpName, origins = c.Passkey.RPID, c.Passkey.RPName, c.Passkey.Origins
	if u, err := url.Parse(c.Server.PublicURL); err == nil && u.Host != "" {
		if rpID == "" {
			rpID = u.Hostname()
		}
		if len(origins) == 0 {
			origins = []string{u.Scheme + "://" + u.Host}
		}
	}
	if rpName == "" {
		rpName = c.Realm.Slug
	}
	return rpID, rpName, origins, rpID != "" && len(origins) > 0
}

// IDs は内部 ID と外部 ID の採番の方式（id.Generators の名前）。
type IDs struct {
	Internal string `yaml:"internal"`
	External string `yaml:"external"`
}

// Server は待ち受けの設定。公開 API と管理 API はポートを分ける（design.md 2.5）。
type Server struct {
	PublicAddr string `yaml:"public_addr"`
	AdminAddr  string `yaml:"admin_addr"`
	// MetricsAddr はメトリクス（Prometheus の形式。GET /metrics）の待ち受け。空なら集めず、待ち受けない。認証が無いので、内部の
	// ネットワークだけに出す（ADR 0157）。
	MetricsAddr string `yaml:"metrics_addr"`
	// MultiInstance は複数インスタンスで動かすか。true なら共有できる EphemeralStore を必須にする。
	MultiInstance bool `yaml:"multi_instance"`
	// ClockSkewWarn は DB との時刻のずれの警告のしきい値（design.md 2.7）。
	ClockSkewWarn Duration `yaml:"clock_skew_warn"`
	// PublicURL は公開 API の外から見た URL（https://id.example.com）。CLI がログイン画面のリンクを示すのに使う。
	PublicURL string `yaml:"public_url"`
	// LoginTemplates はホスト型ログイン画面のテンプレート（login.html。フィーチャー oidc_logout ならあれば logout.html も）を置いた
	// ディレクトリ。空なら組み込みのもの。
	LoginTemplates string `yaml:"login_templates"`
	// TrustedProxies は X-Forwarded-For を信じる接続元（リバースプロキシ・ロードバランサー）の IP か CIDR（ADR 0088）。
	// 空なら X-Forwarded-For を読まず、接続元は RemoteAddr。
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AcceptTraceparent は、公開 API で受けた traceparent の trace-id を引き継ぐか（ADR 0140）。false なら新しく作る。
	// 管理 API（サービスが呼ぶ口）ではいつも引き継ぐ。
	AcceptTraceparent bool `yaml:"accept_traceparent"`
	// ClientCertificates はクライアント証明書の受け取り方（X.509 の認証方式など。ADR 0103）。
	ClientCertificates ClientCertificates `yaml:"client_certificates"`
	// AdminConsoleURL は運営者の画面（フィーチャー admin_console）の外から見たオリジン（https://admin.example.com）。
	// 管理のリスナーで配る。空なら運営者の画面を出さない（ADR 0145）。
	AdminConsoleURL string `yaml:"admin_console_url"`
	// AdminConsoleSecretEnv は運営者の画面の OIDC クライアントの秘密（32 バイト以上）を持つ環境変数の名前。読んだ後に消す。
	AdminConsoleSecretEnv string `yaml:"admin_console_secret_env"`
}

// ClientCertificates はクライアント証明書の受け取り方。mTLS の専用の待ち受けと、TLS を終端するプロキシのヘッダーがある。
// 受け取った証明書の確かめ（連鎖・失効など）は方式が行う。
type ClientCertificates struct {
	// MTLSAddr はクライアント証明書を求める TLS の専用の待ち受け。空なら待ち受けない。認証方式のログインと登録の
	// パス（/v1/login/methods/{method}:…、/v1/login/second-factor/{method}:…、/v1/me/credentials/{method}:enroll-…）だけを通す。
	MTLSAddr string `yaml:"mtls_addr"`
	// CertFile と KeyFile はその待ち受けのサーバー証明書と鍵（PEM）。
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
	// Header は TLS を終端するプロキシが本人の証明書を渡すヘッダーの名前。Proxies から直接つないだ要求でだけ読み、
	// それ以外の要求では無視する。空なら読まない。
	Header string `yaml:"header"`
	// HeaderFormat はヘッダーの形：pem（既定。URL エンコードした PEM。nginx の $ssl_client_escaped_cert、AWS ALB）か
	// der_base64（DER の Base64 をカンマで区切る。Traefik）。
	HeaderFormat string `yaml:"header_format"`
	// Proxies はヘッダーを信じる直接の接続元（RemoteAddr）の IP か CIDR。server.trusted_proxies とは別に、明示して書く。
	Proxies []string `yaml:"proxies"`
}

// ProxyPrefixes は Proxies を範囲にする。
func (c ClientCertificates) ProxyPrefixes() ([]netip.Prefix, error) {
	ps, err := Server{TrustedProxies: c.Proxies}.TrustedProxyPrefixes()
	if err != nil {
		return nil, fmt.Errorf("server.client_certificates.proxies: %w", err)
	}
	return ps, nil
}

func (c ClientCertificates) validate(s Server) []string {
	var problems []string
	if c.MTLSAddr != "" {
		if c.CertFile == "" || c.KeyFile == "" {
			problems = append(problems, "server.client_certificates.mtls_addr needs cert_file and key_file")
		}
		if c.MTLSAddr == s.PublicAddr || c.MTLSAddr == s.AdminAddr {
			problems = append(problems, "server.client_certificates.mtls_addr must differ from public_addr and admin_addr")
		}
	}
	if c.Header != "" {
		if len(c.Proxies) == 0 {
			problems = append(problems, "server.client_certificates.header needs proxies (the addresses of the TLS-terminating proxies)")
		}
		if _, err := c.ProxyPrefixes(); err != nil {
			problems = append(problems, err.Error())
		}
		switch c.HeaderFormat {
		case "", "pem", "der_base64":
		default:
			problems = append(problems, "server.client_certificates.header_format must be pem or der_base64")
		}
	}
	return problems
}

// TrustedProxyPrefixes は TrustedProxies を範囲にする。IP だけなら /32（IPv6 は /128）。誤った値があればエラー。
func (s Server) TrustedProxyPrefixes() ([]netip.Prefix, error) {
	return parsePrefixes("server.trusted_proxies", s.TrustedProxies)
}

// parsePrefixes は IP か CIDR の一覧を範囲にする。IP だけなら /32（IPv6 は /128）。field はエラーに出す設定の項目。
func parsePrefixes(field string, vs []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(vs))
	for _, v := range vs {
		if p, err := netip.ParsePrefix(v); err == nil {
			if p.Addr().Is4In6() {
				// 照合は Unmap した IPv4 で行うので、IPv4 射影の CIDR は IPv4 の CIDR に直す。
				// /96 より短いと IPv4 射影の外の IPv6 まで含むので受け付けない。
				if p.Bits() < 96 {
					return nil, fmt.Errorf("%s: %q is an IPv4-mapped prefix shorter than /96", field, v)
				}
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an IP or CIDR", field, v)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Adapter はアダプタの選択とその設定。driver 以外の項目はアダプタに渡す。
type Adapter struct {
	Driver  string            `yaml:"driver"`
	Options map[string]string `yaml:",inline"`
}

// Realm は最初の realm の設定。
type Realm struct {
	Slug     string `yaml:"slug"`
	Timezone string `yaml:"timezone"`
	// VerifiedVia はメールを「確認済み」とみなす経路（design.md 4.1）。
	// メールを送れない環境では code を外し、OAuth と運営者による登録で運用する。
	VerifiedVia []string `yaml:"verified_via"`
	// OrgCreation は共有 Org を作れる人（design.md 4.11）：anyone / operators_only / invite_only。
	// 運営者は管理 API からいつでも作れる。
	OrgCreation string `yaml:"org_creation"`
	// OrgDeletionGrace は Org の削除の猶予期間（design.md 4.10）。0 は猶予なし（今削除する）。
	OrgDeletionGrace Duration `yaml:"org_deletion_grace"`
	// UserDeletionGrace はアカウントの削除の猶予期間（design.md 4.10）。0 は猶予なし。
	UserDeletionGrace Duration `yaml:"user_deletion_grace"`
	// ClientDataRetention は監査ログの IP と User-Agent の全文を読める期間（design.md 9.6）。期間の後は切り詰めた値だけが残る。
	ClientDataRetention Duration `yaml:"client_data_retention"`
	// QuotaCount は Quota（フィーチャー quota）で数えるもの（design.md 11.14）。active な Membership は必ず数える。
	QuotaCount QuotaCount `yaml:"quota_count"`
	// AuditRetention は監査ログの保持期間（design.md 6.5）。過ぎたら先頭から切り詰める。0 は切り詰めない。
	AuditRetention Duration `yaml:"audit_retention"`
	// EndedRetention は失効・期限切れのセッション、配送済みの outbox、発火済みの予約イベントを残す期間（9.6）。0 は消さない。
	EndedRetention Duration `yaml:"ended_retention"`
	// EmailStorage はメールの保持モード（9.6）：encrypted（暗号文 + インデックス）/ index_only（インデックスのみ）。
	EmailStorage string `yaml:"email_storage"`
	// DeclaredContextClients は判定（authz:check）で認証の文脈を申告できる呼び出し元（サービスアカウントの公開 ID。ADR 0084）。
	// 申告の文脈は attested でなく、付与の条件にしか効かない。空なら誰も申告できない。
	DeclaredContextClients []string `yaml:"declared_context_clients"`
	// PasskeyPolicy は認証器のポリシー（フィーチャー passkey_attestation。ADR 0096）。登録とログインのたびに判定する。
	PasskeyPolicy *attestation.Policy `yaml:"passkey_policy"`
	// DisabledMethods は既定の realm で止める認証方式のプラグイン（方式の名前。ADR 0104）。新しい realm の既定値にもなる。
	DisabledMethods []string `yaml:"disabled_methods"`
	// RequirePushedAuthorizationRequests は既定の realm のすべての連携先に PAR（RFC 9126）を求める（フィーチャー par。
	// ADR 0112）。新しい realm の既定値にもなる。
	RequirePushedAuthorizationRequests bool `yaml:"require_pushed_authorization_requests"`
	// FAPI2SecurityProfile は既定の realm のすべての連携先に FAPI 2.0 Security Profile を強いる（フィーチャー fapi2。ADR 0117）。
	// 新しい realm の既定値にもなる。
	FAPI2SecurityProfile bool `yaml:"fapi2_security_profile"`
}

// KnownEmailStorage は realm.email_storage の値。
var KnownEmailStorage = []string{"encrypted", "index_only"}

// QuotaCount は Quota で数えるもの。既定はすべて数える。
type QuotaCount struct {
	Invited   bool `yaml:"invited"`   // 受け入れ待ちの招待
	Future    bool `yaml:"future"`    // 有効期間がまだ始まっていない Membership
	Suspended bool `yaml:"suspended"` // 停止中の Membership
}

// KnownOrgCreation は realm.org_creation の値。
var KnownOrgCreation = []string{"anyone", "operators_only", "invite_only"}

// KnownVerifiedVia は経路の名前。
var KnownVerifiedVia = []string{"code", "oauth_provider", "sso", "invitation", "admin"}

// Security はセキュリティ設定の階層の、ホスト先の段。
type Security struct {
	Session   SessionRules `yaml:"session"`
	EmailFlow EmailFlow    `yaml:"email_flow"`
	Login     Login        `yaml:"login"`
	// SecondFactor は2段階認証（design.md 2.8、4.1）。
	SecondFactor SecondFactor `yaml:"second_factor"`
	// Password はフィーチャー password（design.md 4.1）。
	Password Password `yaml:"password"`
	// Recovery はアカウントの復旧（design.md 4.12）。
	Recovery Recovery `yaml:"recovery"`
	// SuspensionCategories は realm で足す停止の種別（design.md 4.7）。組み込みの種別は書かない。
	// 停止・解除できるのは realm:owner だけ。
	SuspensionCategories []string `yaml:"suspension_categories"`
	// Warnings は警告のコードごとのアクション（ignore / warn / deny。design.md 10章）。無いコードは既定に従う。
	Warnings map[string]string `yaml:"warnings"`
	// Lockout はアカウント単位のロックアウト（フィーチャー account_lockout。ADR 0105）。
	Lockout Lockout `yaml:"lockout"`
	// Devices は端末の記憶（フィーチャー device_recognition。ADR 0105）。
	Devices Devices `yaml:"devices"`
	// LoginRisk はログインのリスクの点数（フィーチャー login_risk。ADR 0105）。
	LoginRisk LoginRisk `yaml:"login_risk"`
	// BotProtection はボット対策（フィーチャー bot_protection。ADR 0105）。
	BotProtection BotProtection `yaml:"bot_protection"`
	// SessionBinding はログインの後のセッションの端末・接続元の監視（フィーチャー session_binding。ADR 0128）。
	SessionBinding SessionBinding `yaml:"session_binding"`
	// Takeover は本人が乗っ取りに気づいて止める仕組み（フィーチャー takeover_response。ADR 0133）。
	Takeover Takeover `yaml:"takeover"`
	// RiskConfirmation はほかのサービスから受けた兆候を本人に尋ねる仕組み（SSF の送信側の user_confirmation。ADR 0150）。
	RiskConfirmation RiskConfirmation `yaml:"risk_confirmation"`
	// AccessHistory は本人に見せるアクセス履歴（フィーチャー access_history。ADR 0132）。
	AccessHistory AccessHistory `yaml:"access_history"`
	// Operator は運営者（realm の範囲のロールを持つ人）の操作の決まり（ADR 0152）。
	Operator Operator `yaml:"operator"`
}

// AccessHistory は本人に見せるアクセス履歴の設定。
type AccessHistory struct {
	// Retention は履歴を残す期間。これより前のものは消す。監査ログより長くはできない（作り直せないため）。
	Retention Duration `yaml:"retention"`
	// Interval は監査ログの続きを読みに行く間隔。
	Interval Duration `yaml:"interval"`
	// Batch は 1 回に読む監査ログのイベントの数。
	Batch int `yaml:"batch"`
}

// SessionBinding はセッションの端末・接続元の監視の設定。
type SessionBinding struct {
	// Window は別々のネットワークを数える時間。
	Window Duration `yaml:"window"`
	// MaxNetworks は window の内にこの数以上の別々のネットワーク（ASN か、引けなければ /24・/64）から使われたら
	// network_flapping とする。
	MaxNetworks int `yaml:"max_networks"`
	// IgnoreNetworks は比較と数え上げから外す接続元（IP か CIDR。会社の出口・自前の VPN など）。
	IgnoreNetworks []string `yaml:"ignore_networks"`
	// 兆候ごとの設定。
	DeviceChanged    SessionSignal `yaml:"device_changed"`
	UserAgentChanged SessionSignal `yaml:"user_agent_changed"`
	CountryChanged   SessionSignal `yaml:"country_changed"`
	ASNChanged       SessionSignal `yaml:"asn_changed"`
	NetworkFlapping  SessionSignal `yaml:"network_flapping"`
	// unfamiliar_* はユーザーが普段使う接続元の一覧（profile）に無いネットワーク・ブラウザの種類。
	UnfamiliarNetwork SessionSignal `yaml:"unfamiliar_network"`
	UnfamiliarBrowser SessionSignal `yaml:"unfamiliar_browser"`
	// Profile はユーザーが普段使う接続元の一覧。
	Profile NetworkProfile `yaml:"profile"`
}

// NetworkProfile はユーザーが普段使う接続元（CIDR・ASN・国）と、そこで使うブラウザの種類の一覧の設定。
type NetworkProfile struct {
	// Enabled が偽なら一覧を作らない（unfamiliar_* も見ない）。
	Enabled bool `yaml:"enabled"`
	// MinObservations は一覧の回数の合計がこれに届いてから unfamiliar_* を見る。
	MinObservations int `yaml:"min_observations"`
	// MaxNetworks はユーザーごとに覚えるネットワークの数、MaxBrowsers はネットワークごとに覚えるブラウザの種類の数。
	MaxNetworks int `yaml:"max_networks"`
	MaxBrowsers int `yaml:"max_browsers"`
	// Retention はこれより長く見ていないネットワーク・ブラウザを捨てる。
	Retention Duration `yaml:"retention"`
}

// SessionSignal は兆候ごとの設定。見つければいつも監査ログ（session.anomaly_detected）に残す。
type SessionSignal struct {
	Enabled bool `yaml:"enabled"`
	// Score は actions の risk で上げるリスクの点数（0〜100）。
	Score int `yaml:"score"`
	// Actions は risk（系列のリスクを score まで上げる）・revoke（系列を失効させる）・notify（本人に知らせる）。既定は空（記録だけ）。
	Actions []string `yaml:"actions"`
}

// KnownSessionBindingActions は security.session_binding.*.actions の値。
var KnownSessionBindingActions = []string{"risk", "revoke", "notify"}

// Signals は兆候の名前ごとの設定。
func (b SessionBinding) Signals() map[string]SessionSignal {
	return map[string]SessionSignal{"device_changed": b.DeviceChanged, "user_agent_changed": b.UserAgentChanged,
		"country_changed": b.CountryChanged, "asn_changed": b.ASNChanged, "network_flapping": b.NetworkFlapping,
		"unfamiliar_network": b.UnfamiliarNetwork, "unfamiliar_browser": b.UnfamiliarBrowser}
}

// IgnorePrefixes は IgnoreNetworks を範囲にする。IP だけなら /32（IPv6 は /128）。誤った値があればエラー。
func (b SessionBinding) IgnorePrefixes() ([]netip.Prefix, error) {
	return parsePrefixes("security.session_binding.ignore_networks", b.IgnoreNetworks)
}

// Lockout はアカウント単位のロックアウトの設定。
type Lockout struct {
	// Threshold は window の内にロックする失敗の回数。
	Threshold int      `yaml:"threshold"`
	Window    Duration `yaml:"window"`
	// LockDuration は最初のロックの長さ。続けてロックされるたびに倍にし、max_lock_duration で止める。
	LockDuration    Duration `yaml:"lock_duration"`
	MaxLockDuration Duration `yaml:"max_lock_duration"`
	// DelayAfter は待ち時間をかけ始める失敗の回数（0 なら待ち時間なし）。base_delay から倍々で max_delay まで。
	DelayAfter int      `yaml:"delay_after"`
	BaseDelay  Duration `yaml:"base_delay"`
	MaxDelay   Duration `yaml:"max_delay"`
}

// Takeover は「自分ではない」の報告と端末の締め出しの設定（ADR 0133）。
type Takeover struct {
	// BlockTTL は端末の締め出しの期間（期限が来れば外れる）。
	BlockTTL Duration `yaml:"block_ttl"`
	// StaleAfter の間使われていない、自分より先に始まった系列は、前からの認証手段が無くても（直近の認証だけで）切れる
	// （認証手段を入れ替えた本人が、古い端末のセッションを片付けられるように。ADR 0133）。0 なら使わない。
	StaleAfter Duration `yaml:"stale_after"`
}

// RiskConfirmation は受けた兆候への本人の答えの設定（ADR 0150）。
type RiskConfirmation struct {
	// Window は兆候を受けてから答えられる期間。
	Window Duration `yaml:"window"`
	// CredentialAge は「自分だ」に使える認証手段の古さ。今のセッションのログインに使った認証手段が、これだけ前（アカウントを
	// 作ったのがもっと後ならアカウントを作ったとき）から本人のもので、兆候を受けるより前からあるものに限る（乗っ取った人が足した
	// 認証手段で点数を下げられないように）。0 なら兆候を受けるより前からあるものに限るだけ。
	CredentialAge Duration `yaml:"credential_age"`
}

// Devices は端末の記憶の設定。
type Devices struct {
	// CookieTTL は端末の Cookie の寿命（ログインのたびに延ばす。400 日以下）。
	CookieTTL Duration `yaml:"cookie_ttl"`
	// MaxPerUser はユーザーごとの端末の上限（超えれば最後に使った時刻の古いものから消す）。
	MaxPerUser int `yaml:"max_per_user"`
	// Notify は新しい端末からのログインを本人に知らせるか（通知 new_device_login）。
	Notify bool `yaml:"notify"`
}

// LoginRisk はログインのリスクの点数（0〜100）。
type LoginRisk struct {
	NewDeviceScore         int `yaml:"new_device_score"`
	UnconfirmedDeviceScore int `yaml:"unconfirmed_device_score"`
	NewCountryScore        int `yaml:"new_country_score"`
	NewASNScore            int `yaml:"new_asn_score"`
	ImpossibleTravelScore  int `yaml:"impossible_travel_score"`
	// MaxSpeedKmh はこれより速く動かないと来られなければ impossible travel とする（km/h）。
	MaxSpeedKmh int `yaml:"max_speed_kmh"`
}

// BotProtection はボット対策の設定。
type BotProtection struct {
	// Mode は always（いつも求める）か suspicious（接続元の失敗が after_failures 回以上のときだけ。既定）。
	Mode string `yaml:"mode"`
	// AfterFailures は suspicious で確認を求め始める、接続元ごとの window の内のログインの失敗の回数。
	AfterFailures int      `yaml:"after_failures"`
	Window        Duration `yaml:"window"`
}

// KnownBotModes は security.bot_protection.mode の値。
var KnownBotModes = []string{"always", "suspicious"}

// Login はログインの要求に共通の守り（design.md 4.9、4.1）。
type Login struct {
	// MinResponseTime はログインの要求（POST /v1/login/...）の応答時間の下限。本人確認の前の応答時間から、
	// アカウントの有無や失敗の理由を読めないようにする。0 なら揃えない。
	MinResponseTime Duration  `yaml:"min_response_time"`
	RateLimit       RateLimit `yaml:"rate_limit"`
}

// RateLimit はログインの要求の回数の上限（固定窓）。0 なら制限しない。
type RateLimit struct {
	Window Duration `yaml:"window"`
	// PerIP は接続元ごとの上限（IPv6 は /64 で数える）。
	PerIP int `yaml:"per_ip"`
	// PerAccount はメールアドレスと接続元ごとの、メールのフローの開始・パスワードとリカバリーコードの照合の上限。
	PerAccount int `yaml:"per_account"`
	// PerAccountTotal はメールアドレスごとの、接続元を問わない上限（第三者が本人を締め出すのを難しくするため、PerAccount
	// より大きくする）。0 なら無い。
	PerAccountTotal int `yaml:"per_account_total"`
}

// SecondFactor は2段階認証の設定。2要素目（passkey / TOTP）を登録したユーザーには、Required でなくても2要素目を求める。
type SecondFactor struct {
	// Required は2段階認証を必須にする。2要素目が未登録のユーザーは、ログインの後に登録だけできる。
	Required bool `yaml:"required"`
	// TTL は2要素目の確認・登録を待つ制限つきのセッションの寿命。TOTP の登録のフローの期限にも使う。
	TTL Duration `yaml:"ttl"`
	// MaxAttempts は TOTP の登録のフローごとの照合の回数の上限。
	MaxAttempts int `yaml:"max_attempts"`
	// Issuer は認証器アプリに表示する発行者の名前。空なら passkey.rp_name か realm.slug。
	Issuer string `yaml:"issuer"`
}

// Recovery はアカウントの復旧の設定。
type Recovery struct {
	// Methods は使える復旧の経路（recovery_code / email / operator_link）。
	Methods []string `yaml:"methods"`
	// TTL は復旧専用のセッションの寿命。
	TTL Duration `yaml:"ttl"`
}

// KnownRecoveryMethods は復旧の経路。
var KnownRecoveryMethods = []string{"recovery_code", "email", "operator_link"}

// Allows は経路が有効かを返す。
func (r Recovery) Allows(method string) bool { return slices.Contains(r.Methods, method) }

// Password はパスワードの設定。最低長は2段階認証の要否で決まる（必須なら 8 文字、そうでなければ 15 文字）。
type Password struct {
	// Argon2 は新しく作るハッシュのパラメータ。変えると、既存のハッシュはログインの成功時に作り直す。
	Argon2 Argon2 `yaml:"argon2"`
}

// Argon2 は argon2id のパラメータ（RFC 9106）。
type Argon2 struct {
	MemoryKiB   uint32 `yaml:"memory_kib"`
	Iterations  uint32 `yaml:"iterations"`
	Parallelism uint8  `yaml:"parallelism"`
}

// EmailFlow はメールのコード・マジックリンクの設定（design.md 4.1）。
type EmailFlow struct {
	TTL         Duration `yaml:"ttl"`
	MaxAttempts int      `yaml:"max_attempts"`
}

// SessionRules はセッションの寿命の規則（design.md 5.4）。短いほど厳しい。
type SessionRules struct {
	AbsoluteLifetime DurationRule `yaml:"absolute_lifetime"`
	IdleTimeout      DurationRule `yaml:"idle_timeout"`
	MaxAuthAge       DurationRule `yaml:"max_auth_age"`
	// ValidityMaxDelay は変更がセッション検証に反映されるまでの遅れの上限（保証値。design.md 5.3）。
	ValidityMaxDelay Duration `yaml:"validity_max_delay"`
	// RotationInterval ごとに Cookie のセッションの ID を入れ替える（5.2）。0 なら入れ替えない。
	RotationInterval Duration `yaml:"rotation_interval"`
	// RotationGrace は入れ替え前の ID を使える猶予。
	RotationGrace Duration `yaml:"rotation_grace"`
	// ByAAL は、セッションを結んだ認証の強さ（AAL。amr から求める。ADR 0093）ごとの寿命の上限（ADR 0134）。キーは aal0〜aal3。
	// 書いた項目だけ、realm・Org で決まる値と oidc の offline_* より短くする（長くはしない）。
	ByAAL map[string]LifetimeLimits `yaml:"by_aal"`
	// LifetimeClasses は AAL の中の細かい段階（任意。ADR 0134）。それぞれ 1 つの AAL に属し、その AAL の値を項目ごとに上書きする。
	// 同じ AAL の中では弱い順に並べ、条件を満たす一番後ろのものが当たる。
	LifetimeClasses []LifetimeClass `yaml:"lifetime_classes"`
}

// LifetimeLimits は寿命の上限（ADR 0134）。0 の項目は上限を置かない。
type LifetimeLimits struct {
	AbsoluteLifetime Duration `yaml:"absolute_lifetime"`
	IdleTimeout      Duration `yaml:"idle_timeout"`
	// OfflineIdleTTL と OfflineMaxTTL は offline_access の認可（ADR 0126）の上限。認可を結んだ認証で決める。
	OfflineIdleTTL Duration `yaml:"offline_idle_ttl"`
	OfflineMaxTTL  Duration `yaml:"offline_max_ttl"`
}

// LifetimeClass は AAL の中の細かい段階（ADR 0134）。
type LifetimeClass struct {
	Name string `yaml:"name"`
	// AAL は属する AAL（0〜3）。認証の AAL がこれと同じときだけ当たる（段階は AAL を変えない）。
	AAL int `yaml:"aal"`
	// Passkey は、この認証で使ったパスキーのどれかが満たす条件（{} ならパスキーを使ったこと）。
	Passkey        LifetimePasskey `yaml:"passkey"`
	LifetimeLimits `yaml:",inline"`
}

// LifetimePasskey はパスキーの条件。書いた項目をすべて満たすこと。
type LifetimePasskey struct {
	// AAGUIDs はプロバイダー（機種）の AAGUID。attestation を確かめていなければ自己申告（ADR 0096）。
	AAGUIDs []string `yaml:"aaguids"`
	// Attested は attestation を信頼の起点まで確かめたパスキーに限る（フィーチャー passkey_attestation）。
	Attested bool `yaml:"attested"`
	// DeviceBound は同期できない（BE フラグの無い）パスキーに限る。
	DeviceBound bool `yaml:"device_bound"`
}

// AALKeys は security.session.by_aal のキー（添字が AAL）。
var AALKeys = []string{"aal0", "aal1", "aal2", "aal3"}

// MaxLifetimeClasses は security.session.lifetime_classes の数の上限。
const MaxLifetimeClasses = 50

// LifetimeByAAL は security.session.by_aal を AAL の数で引ける形にする（設定の検査で確かめ済み）。
func (s SessionRules) LifetimeByAAL() map[int]LifetimeLimits {
	if len(s.ByAAL) == 0 {
		return nil
	}
	out := make(map[int]LifetimeLimits, len(s.ByAAL))
	for n, k := range AALKeys {
		if l, ok := s.ByAAL[k]; ok {
			out[n] = l
		}
	}
	return out
}

func (l LifetimeLimits) validate(key string) []string {
	var problems []string
	if l.AbsoluteLifetime < 0 || l.IdleTimeout < 0 || l.OfflineIdleTTL < 0 || l.OfflineMaxTTL < 0 {
		problems = append(problems, key+": durations must not be negative")
	}
	if l.OfflineIdleTTL > 0 && l.OfflineMaxTTL > 0 && l.OfflineMaxTTL < l.OfflineIdleTTL {
		problems = append(problems, key+".offline_max_ttl must be at least offline_idle_ttl")
	}
	return problems
}

func (s SessionRules) validateLifetime() []string {
	var problems []string
	for k, l := range s.ByAAL {
		if !slices.Contains(AALKeys, k) {
			problems = append(problems, fmt.Sprintf("security.session.by_aal: unknown key %q (use aal0 to aal3)", k))
			continue
		}
		problems = append(problems, l.validate("security.session.by_aal."+k)...)
	}
	if len(s.LifetimeClasses) > MaxLifetimeClasses {
		problems = append(problems, fmt.Sprintf("security.session.lifetime_classes: at most %d classes", MaxLifetimeClasses))
	}
	seen := map[string]bool{}
	for i, c := range s.LifetimeClasses {
		key := fmt.Sprintf("security.session.lifetime_classes[%d]", i)
		switch {
		case !categoryRE.MatchString(c.Name):
			problems = append(problems, fmt.Sprintf("%s.name: %q must match %s", key, c.Name, categoryRE))
		case slices.Contains(AALKeys, c.Name) || seen[c.Name]:
			problems = append(problems, fmt.Sprintf("%s.name: %q is already used", key, c.Name))
		}
		seen[c.Name] = true
		if c.AAL < 0 || c.AAL > 3 {
			problems = append(problems, key+".aal must be 0 to 3")
		}
		for _, a := range c.Passkey.AAGUIDs {
			if _, err := uuid.Parse(a); err != nil || len(a) != 36 {
				problems = append(problems, fmt.Sprintf("%s.passkey.aaguids: %q is not a UUID", key, a))
			}
		}
		problems = append(problems, c.validate(key)...)
	}
	return problems
}

// DurationRule は時間の項目の、既定値と realm・Org が設定できる範囲。
type DurationRule struct {
	Default     Duration `yaml:"default"`
	Min         Duration `yaml:"min"`
	Max         Duration `yaml:"max"`
	OrgMayRelax bool     `yaml:"org_may_relax"`
}

// Rule は settings の規則にする。
func (d DurationRule) Rule(key string) settings.Duration {
	return settings.Duration{
		Key: key, Default: d.Default.D(), Min: d.Min.D(), Max: d.Max.D(),
		Direction: settings.LowerIsStricter, OrgMayRelax: d.OrgMayRelax,
	}
}

// 組み込みの停止の種別（authn/account と同じ）。
var (
	builtinCategories = []string{"tos_violation", "customer_request", "security_risk", "billing"}
	categoryRE        = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

// Outbox は outbox の送出の設定。
type Outbox struct {
	Interval Duration `yaml:"interval"`
	Batch    int      `yaml:"batch"`
}

// Entitlements はフィーチャー entitlements の設定（ADR 0131）。
type Entitlements struct {
	// Storage は entitlements の表を置く場所。項目ごと省略すると IAM の storage と同じ設定（同じ DB の entitlements_ の表）。
	// 別の DB を指せば、IAM の DB と別に運べる。
	Storage Adapter `yaml:"storage"`
	// 日数の全体の値（0 なら既定値：未払いの一時停止から終了まで 7 日、終了後のデータの保持 30 日、落ちたときに写しを使う長さ 24 時間）
	// と、無料のサービスアカウントの枠の全体の値（省けば 3。ADR 0148）。
	EntitlementsTiming `yaml:",inline"`
	// Services は連携先（プランの service）ごとの上書き。0 の項目は全体の値を使う。
	Services map[string]EntitlementsTiming `yaml:"services"`
}

// EntitlementsTiming は entitlements の日数（ADR 0131 の「日数の設定」）と無料のサービスアカウントの枠（ADR 0148）。
type EntitlementsTiming struct {
	UnpaidSuspension Duration `yaml:"unpaid_suspension"`
	DataRetention    Duration `yaml:"data_retention"`
	StaleIfError     Duration `yaml:"stale_if_error"`
	// MachineIncluded は無料のサービスアカウントの枠の数。省けば上の段（全体の値、無ければ 3）。0 は無料枠なし。
	// プランの machine_included で上書きできる。
	MachineIncluded *int `yaml:"machine_included"`
}

func (t EntitlementsTiming) timing() entitlements.Timing {
	return entitlements.Timing{UnpaidSuspension: t.UnpaidSuspension.D(), DataRetention: t.DataRetention.D(), StaleIfError: t.StaleIfError.D(),
		MachineIncluded: t.MachineIncluded}
}

// EntitlementsSettings は entitlements の日数の設定を返す。
func (c Config) EntitlementsSettings() entitlements.Settings {
	out := entitlements.Settings{Default: c.Entitlements.timing(), Services: map[string]entitlements.Timing{}}
	for name, t := range c.Entitlements.Services {
		out.Services[name] = t.timing()
	}
	return out
}

func (c Config) validateEntitlements() []string {
	var problems []string
	check := func(where string, t EntitlementsTiming) {
		if t.UnpaidSuspension < 0 || t.DataRetention < 0 || t.StaleIfError < 0 {
			problems = append(problems, where+": durations must not be negative")
		}
		if t.MachineIncluded != nil && (*t.MachineIncluded < 0 || *t.MachineIncluded > entitlements.MaxSeats) {
			problems = append(problems, where+": machine_included must be between 0 and 1000000")
		}
	}
	check("entitlements", c.Entitlements.EntitlementsTiming)
	for name, t := range c.Entitlements.Services {
		if !entitlements.ValidService(name) {
			problems = append(problems, fmt.Sprintf("entitlements.services: invalid service %q", name))
		}
		check("entitlements.services."+name, t)
	}
	return problems
}

// EntitlementsStorage は entitlements の Storage の設定を返す（省略していれば storage と同じ）。
func (c Config) EntitlementsStorage() Adapter {
	if c.Entitlements.Storage.Driver == "" {
		return c.Storage
	}
	return c.Entitlements.Storage
}

// OrgDomains は証明済みのドメインの確かめ直しの設定（ADR 0087）。
type OrgDomains struct {
	// Recheck は1つのドメインの TXT を確かめ直す間隔。0 なら確かめ直さない。
	Recheck Duration `yaml:"recheck"`
	// Grace は TXT が見つからなくなってから証明を外すまでの猶予。
	Grace Duration `yaml:"grace"`
}

// Duration は "30s"、"720h" などの形の時間。日数は "30d" と書ける。
type Duration time.Duration

// D は time.Duration を返す。
func (d Duration) D() time.Duration { return time.Duration(d) }

// UnmarshalYAML は時間を読む。
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	var s string
	if err := n.Decode(&s); err != nil {
		return err
	}
	v, err := ParseDuration(s)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// maxDays は日数で書ける上限（約100年。time.Duration のあふれを防ぐ）。
const maxDays = 36500

// ParseDuration は time.ParseDuration に日（d）を足したもの。
func ParseDuration(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		var n int
		if _, err := fmt.Sscanf(days, "%d", &n); err != nil || fmt.Sprint(n) != days || n < 0 || n > maxDays {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

// Default は既定の設定（design.md の既定値）。
// Operator は運営者の操作の決まり（ADR 0152）。
type Operator struct {
	// RequirePasskey なら、ユーザーのセッション・運営者の画面のトークンで管理 API を使うには、この iam に登録した passkey で
	// 認証していること（amr に hwk）を求める。外部 IdP（Org の SSO を含む）だけのログインでは運営者の操作をさせない。
	// 管理者の権限を含む Personal Access Token の発行にも同じことを求める。既定は真。
	RequirePasskey bool `yaml:"require_passkey"`
}

func Default() Config {
	day := 24 * time.Hour
	return Config{
		Server:      Server{PublicAddr: ":8080", AdminAddr: "127.0.0.1:8081", ClockSkewWarn: Duration(time.Second)},
		Storage:     Adapter{Driver: "sqlite", Options: map[string]string{"path": "iam.db", "auto_migrate": "true"}},
		Ephemeral:   Adapter{Driver: "memory"},
		KeyStore:    Adapter{Driver: "file", Options: map[string]string{"path": "keys.json"}},
		EventSink:   Adapter{Driver: "stdout"},
		Notifier:    Adapter{Driver: "dev"},
		BreachCheck: Adapter{Driver: "hibp"},
		Realm: Realm{Slug: "default", Timezone: "UTC", VerifiedVia: []string{"code", "oauth_provider", "sso", "admin"},
			OrgCreation: "anyone", OrgDeletionGrace: Duration(30 * day),
			UserDeletionGrace: Duration(30 * day), ClientDataRetention: Duration(30 * day),
			QuotaCount:     QuotaCount{Invited: true, Future: true, Suspended: true},
			AuditRetention: Duration(90 * day), EndedRetention: Duration(7 * day), EmailStorage: "encrypted"},
		Security: Security{Session: SessionRules{
			AbsoluteLifetime: DurationRule{Default: Duration(30 * day), Min: Duration(time.Hour), Max: Duration(90 * day)},
			IdleTimeout:      DurationRule{Default: Duration(7 * day), Min: Duration(5 * time.Minute), Max: Duration(30 * day)},
			MaxAuthAge:       DurationRule{Default: Duration(15 * time.Minute), Min: Duration(time.Minute), Max: Duration(day)},
			ValidityMaxDelay: Duration(30 * time.Second),
			RotationInterval: Duration(time.Hour),
			RotationGrace:    Duration(time.Minute),
		}, EmailFlow: EmailFlow{TTL: Duration(10 * time.Minute), MaxAttempts: 5},
			SecondFactor: SecondFactor{TTL: Duration(10 * time.Minute), MaxAttempts: 5},
			Password:     Password{Argon2: Argon2{MemoryKiB: 64 * 1024, Iterations: 2, Parallelism: 1}},
			Recovery:     Recovery{Methods: slices.Clone(KnownRecoveryMethods), TTL: Duration(15 * time.Minute)},
			Login: Login{MinResponseTime: Duration(300 * time.Millisecond),
				RateLimit: RateLimit{Window: Duration(10 * time.Minute), PerIP: 100, PerAccount: 5, PerAccountTotal: 20}},
			Lockout: Lockout{Threshold: 10, Window: Duration(15 * time.Minute), LockDuration: Duration(15 * time.Minute),
				MaxLockDuration: Duration(day), DelayAfter: 3, BaseDelay: Duration(time.Second), MaxDelay: Duration(30 * time.Second)},
			Devices:          Devices{CookieTTL: Duration(400 * day), MaxPerUser: 50, Notify: true},
			Takeover:         Takeover{BlockTTL: Duration(90 * day), StaleAfter: Duration(3 * day)},
			RiskConfirmation: RiskConfirmation{Window: Duration(3 * day), CredentialAge: Duration(7 * day)},
			LoginRisk: LoginRisk{NewDeviceScore: 60, UnconfirmedDeviceScore: 30, NewCountryScore: 70, NewASNScore: 30,
				ImpossibleTravelScore: 90, MaxSpeedKmh: 1000},
			BotProtection: BotProtection{Mode: "suspicious", AfterFailures: 5, Window: Duration(10 * time.Minute)},
			SessionBinding: SessionBinding{Window: Duration(10 * time.Minute), MaxNetworks: 4,
				DeviceChanged:     SessionSignal{Enabled: true, Score: 90, Actions: []string{}},
				UserAgentChanged:  SessionSignal{Enabled: true, Score: 60, Actions: []string{}},
				CountryChanged:    SessionSignal{Enabled: true, Score: 70, Actions: []string{}},
				ASNChanged:        SessionSignal{Enabled: true, Score: 30, Actions: []string{}},
				NetworkFlapping:   SessionSignal{Enabled: true, Score: 70, Actions: []string{}},
				UnfamiliarNetwork: SessionSignal{Enabled: true, Score: 50, Actions: []string{}},
				UnfamiliarBrowser: SessionSignal{Enabled: true, Score: 50, Actions: []string{}},
				Profile:           NetworkProfile{Enabled: true, MinObservations: 5, MaxNetworks: 20, MaxBrowsers: 5, Retention: Duration(90 * 24 * time.Hour)}},
			AccessHistory: AccessHistory{Retention: Duration(90 * day), Interval: Duration(5 * time.Second), Batch: 500},
			Operator:      Operator{RequirePasskey: true},
		},
		Outbox:     Outbox{Interval: Duration(time.Second), Batch: 100},
		OrgDomains: OrgDomains{Recheck: Duration(day), Grace: Duration(7 * day)},
		IDs:        IDs{Internal: "uuidv7", External: "random"},
		OIDC: OIDC{Impersonation: Impersonation{TokenTTL: Duration(10 * time.Minute), MaxAuthAge: Duration(5 * time.Minute), MinFactors: 2,
			Request:     ImpersonationRequest{PendingTTL: Duration(24 * time.Hour), WindowDefault: Duration(30 * time.Minute), WindowMax: Duration(2 * time.Hour)},
			Unconsented: ImpersonationUnconsented{Approvers: 1, NotifyHoldMax: Duration(90 * 24 * time.Hour)}},
			CodeTTL: Duration(time.Minute), IDTokenTTL: Duration(time.Hour), AccessTokenTTL: Duration(10 * time.Minute),
			RefreshTokenTTL: Duration(30 * day), RetiredKeyTTL: Duration(7 * day), OfflineIdleTTL: Duration(30 * day), OfflineMaxTTL: Duration(365 * day),
			DeviceCodeTTL: Duration(10 * time.Minute), DevicePollInterval: Duration(5 * time.Second),
			CIBATTL: Duration(5 * time.Minute), CIBAPollInterval: Duration(5 * time.Second), PARRequestURITTL: Duration(time.Minute)},
		ServiceAccounts:      ServiceAccounts{TokenTTL: Duration(10 * time.Minute), MaxPerOrg: 20},
		PersonalAccessTokens: PersonalAccessTokens{MaxPerUser: 50},
		Authz:                Authz{BatchCheckMax: 100},
	}
}

// Load は path を読み、既定値に重ねて検証する。
func Load(path string) (Config, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- 設定ファイルのパスは運用者が指定する
	if err != nil {
		return Config{}, err
	}
	return Parse(b)
}

// Parse は YAML を読み、既定値に重ねて検証する。未知の項目はエラーにする。
func Parse(b []byte) (Config, error) {
	c := Default()
	// アダプタの項目は差し替える（既定の sqlite の path が memory に残らないように）。
	c.Storage, c.Ephemeral, c.KeyStore, c.EventSink, c.Notifier = Adapter{}, Adapter{}, Adapter{}, Adapter{}, Adapter{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	d := Default()
	for _, p := range []struct {
		name     string
		got, def *Adapter
	}{
		{"storage", &c.Storage, &d.Storage}, {"ephemeral", &c.Ephemeral, &d.Ephemeral}, {"keystore", &c.KeyStore, &d.KeyStore},
		{"event_sink", &c.EventSink, &d.EventSink}, {"notifier", &c.Notifier, &d.Notifier},
	} {
		switch {
		case p.got.Driver != "":
		case len(p.got.Options) == 0:
			// 項目ごと省略したときだけ既定値を使う。
			*p.got = *p.def
		default:
			// driver を書き忘れたまま既定のアダプタで別の場所を使い始めないように拒否する。
			return Config{}, fmt.Errorf("config: %s.driver is required when %s has options", p.name, p.name)
		}
	}
	if c.Entitlements.Storage.Driver == "" && len(c.Entitlements.Storage.Options) > 0 {
		// 書き忘れたまま IAM の storage の場所を使い始めないように拒否する。
		return Config{}, errors.New("config: entitlements.storage.driver is required when entitlements.storage has options")
	}
	return c, c.Validate()
}

func (c Config) validatePasskey() []string {
	var problems []string
	rpID, _, origins, ok := c.PasskeyRP()
	if !ok {
		if c.Passkey.RPID != "" || len(c.Passkey.Origins) > 0 {
			problems = append(problems, "passkey: rp_id and origins are required (or set server.public_url)")
		}
		return problems
	}
	if strings.ContainsAny(rpID, ":/") || strings.Trim(rpID, ".") != rpID {
		problems = append(problems, "passkey.rp_id must be a domain name without scheme or port")
	}
	for _, o := range origins {
		u, err := url.Parse(o)
		if err != nil || !(u.Scheme == "https" || (c.Dev && u.Scheme == "http")) || u.Host == "" || u.User != nil ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			problems = append(problems, fmt.Sprintf("passkey.origins: %q must be an https origin (http only with dev: true)", o))
		}
	}
	return problems
}

// methodNameRE は認証方式のプラグインの名前（authn/method と同じ）。
var methodNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)

// validateMethods は methods と realm.disabled_methods の方式の名前の形を確かめる（項目は起動時に方式が確かめる。ADR 0104）。
func (c Config) validateMethods() []string {
	var problems []string
	for name := range c.Methods {
		if !methodNameRE.MatchString(name) {
			problems = append(problems, fmt.Sprintf("methods: invalid method name %q", name))
		}
	}
	for _, name := range c.Realm.DisabledMethods {
		if !methodNameRE.MatchString(name) {
			problems = append(problems, fmt.Sprintf("realm.disabled_methods: invalid method name %q", name))
		}
	}
	return problems
}

func (c Config) validateAttestation() []string {
	var problems []string
	a := c.Passkey.Attestation
	if a.Conveyance != "" && !slices.Contains(KnownConveyance, a.Conveyance) {
		problems = append(problems, fmt.Sprintf("passkey.attestation.conveyance: unknown value %q", a.Conveyance))
	}
	if a.MetadataRefresh < 0 || (a.MetadataRefresh > 0 && a.MetadataRefresh.D() < time.Minute) {
		problems = append(problems, "passkey.attestation.metadata_refresh must be at least 1m")
	}
	for i, t := range a.TrustedAuthenticators {
		if _, err := attestation.Normalize(&attestation.Policy{AllowedAAGUIDs: []string{t.AAGUID}}); err != nil || t.AAGUID == "" {
			problems = append(problems, fmt.Sprintf("passkey.attestation.trusted_authenticators[%d].aaguid: invalid aaguid %q", i, t.AAGUID))
		}
		if len(t.RootFiles) == 0 {
			problems = append(problems, fmt.Sprintf("passkey.attestation.trusted_authenticators[%d].root_files is required", i))
		}
	}
	if _, err := attestation.Normalize(c.Realm.PasskeyPolicy); err != nil {
		problems = append(problems, "realm.passkey_policy: "+err.Error())
	}
	return problems
}

func (c Config) validateHooks() []string {
	var problems []string
	for name, h := range c.Hooks {
		if !slices.Contains(port.Hooks, name) {
			problems = append(problems, fmt.Sprintf("hooks: unknown hook %q", name))
			continue
		}
		if h.Timeout < 0 || h.Timeout > Duration(5*time.Second) {
			problems = append(problems, fmt.Sprintf("hooks.%s.timeout must be between 0 and 5s", name))
		}
		if h.URL == "" {
			if h.SecretEnv != "" {
				problems = append(problems, fmt.Sprintf("hooks.%s.secret_env needs url", name))
			}
			continue
		}
		u, err := url.Parse(h.URL)
		if err != nil || !(u.Scheme == "https" || (c.Dev && u.Scheme == "http")) || u.Host == "" || u.User != nil || u.Fragment != "" {
			problems = append(problems, fmt.Sprintf("hooks.%s.url must be an https URL (http only with dev: true)", name))
		}
		if h.SecretEnv == "" {
			problems = append(problems, fmt.Sprintf("hooks.%s.secret_env is required", name))
		}
	}
	return problems
}

// WarningActions は security.warnings を評価器の形にする。
func (c Config) WarningActions() map[string]warning.Action {
	out := make(map[string]warning.Action, len(c.Security.Warnings))
	for code, a := range c.Security.Warnings {
		out[code] = warning.Action(a)
	}
	return out
}

// Validate は設定の矛盾を検出する。危険な構成は起動を拒否する（design.md 2.5）。
func (c Config) Validate() error {
	var problems []string
	if _, err := c.Server.TrustedProxyPrefixes(); err != nil {
		problems = append(problems, err.Error())
	}
	problems = append(problems, c.Server.ClientCertificates.validate(c.Server)...)
	if c.Server.PublicAddr == "" || c.Server.AdminAddr == "" {
		problems = append(problems, "server.public_addr and server.admin_addr are required")
	} else if c.Server.PublicAddr == c.Server.AdminAddr {
		problems = append(problems, "server.public_addr and server.admin_addr must differ")
	}
	if a := c.Server.MetricsAddr; a != "" && (a == c.Server.PublicAddr || a == c.Server.AdminAddr || a == c.Server.ClientCertificates.MTLSAddr) {
		problems = append(problems, "server.metrics_addr must differ from public_addr, admin_addr and client_certificates.mtls_addr")
	}
	if u := c.Server.PublicURL; u != "" && !validOrigin(u, c.Dev) {
		problems = append(problems, "server.public_url must be an https origin (http only with dev: true)")
	}
	if u := c.Server.AdminConsoleURL; u != "" {
		if !validOrigin(u, c.Dev) {
			problems = append(problems, "server.admin_console_url must be an https origin (http only with dev: true)")
		}
		if c.Server.AdminConsoleSecretEnv == "" {
			problems = append(problems, "server.admin_console_secret_env is required with server.admin_console_url")
		}
	}
	if c.Notifier.Driver == "dev" && !c.Dev {
		problems = append(problems, "notifier.driver=dev is only allowed with dev: true")
	}
	if c.Realm.Slug == "" {
		problems = append(problems, "realm.slug is required")
	}
	if c.Realm.OrgDeletionGrace < 0 {
		problems = append(problems, "realm.org_deletion_grace must not be negative")
	}
	if c.Realm.UserDeletionGrace < 0 {
		problems = append(problems, "realm.user_deletion_grace must not be negative")
	}
	if c.Realm.ClientDataRetention <= 0 {
		problems = append(problems, "realm.client_data_retention must be positive")
	}
	if c.Realm.AuditRetention < 0 || c.Realm.EndedRetention < 0 {
		problems = append(problems, "realm.audit_retention and realm.ended_retention must not be negative")
	}
	if !slices.Contains(KnownEmailStorage, c.Realm.EmailStorage) {
		problems = append(problems, fmt.Sprintf("realm.email_storage: unknown %q (known: %v)", c.Realm.EmailStorage, KnownEmailStorage))
	}
	o := c.OIDC
	if o.CodeTTL <= 0 || o.CodeTTL > Duration(10*time.Minute) {
		problems = append(problems, "oidc.code_ttl must be positive and at most 10m")
	}
	if o.IDTokenTTL <= 0 || o.AccessTokenTTL <= 0 || o.RefreshTokenTTL <= 0 {
		problems = append(problems, "oidc: token ttls must be positive")
	}
	if o.OfflineIdleTTL <= 0 || o.OfflineMaxTTL < o.OfflineIdleTTL {
		problems = append(problems, "oidc.offline_idle_ttl must be positive and oidc.offline_max_ttl must not be shorter")
	}
	if o.RetiredKeyTTL <= o.IDTokenTTL || o.RetiredKeyTTL <= o.AccessTokenTTL {
		// 退役した鍵は、その鍵で署名した ID トークンと JWT のアクセストークン（ADR 0123）の期限まで JWKS に残す。
		problems = append(problems, "oidc.retired_key_ttl must be longer than oidc.id_token_ttl and oidc.access_token_ttl")
	}
	if o.DeviceCodeTTL <= 0 || o.DeviceCodeTTL > Duration(30*time.Minute) {
		problems = append(problems, "oidc.device_code_ttl must be positive and at most 30m")
	}
	if o.DevicePollInterval < Duration(time.Second) || o.DevicePollInterval > Duration(time.Minute) {
		problems = append(problems, "oidc.device_poll_interval must be within [1s, 1m]")
	}
	if o.CIBATTL < Duration(30*time.Second) || o.CIBATTL > Duration(10*time.Minute) {
		problems = append(problems, "oidc.ciba_ttl must be within [30s, 10m]")
	}
	if o.CIBAPollInterval < Duration(time.Second) || o.CIBAPollInterval > Duration(time.Minute) {
		problems = append(problems, "oidc.ciba_poll_interval must be within [1s, 1m]")
	}
	if o.PARRequestURITTL <= 0 || o.PARRequestURITTL > Duration(10*time.Minute) {
		problems = append(problems, "oidc.par_request_uri_ttl must be positive and at most 10m")
	}
	if im := o.Impersonation; im.TokenTTL <= 0 || im.TokenTTL > Duration(time.Hour) || im.MaxAuthAge <= 0 || im.MaxAuthAge > Duration(time.Hour) {
		problems = append(problems, "oidc.impersonation: token_ttl and max_auth_age must be positive and at most 1h")
	}
	if m := o.Impersonation.MinFactors; m < 0 || m > 3 {
		problems = append(problems, "oidc.impersonation.min_factors must be between 0 and 3")
	}
	if rq := o.Impersonation.Request; rq.PendingTTL < Duration(time.Hour) || rq.PendingTTL > Duration(30*24*time.Hour) {
		problems = append(problems, "oidc.impersonation.request.pending_ttl must be between 1h and 30d")
	}
	if rq := o.Impersonation.Request; rq.WindowMax < Duration(time.Minute) || rq.WindowMax > Duration(24*time.Hour) ||
		rq.WindowDefault < Duration(time.Minute) || rq.WindowDefault > rq.WindowMax {
		problems = append(problems, "oidc.impersonation.request: window_max must be between 1m and 24h, and window_default between 1m and window_max")
	}
	if u := o.Impersonation.Unconsented; u.Approvers < 0 || u.Approvers > 3 {
		problems = append(problems, "oidc.impersonation.unconsented.approvers must be between 0 and 3")
	}
	if u := o.Impersonation.Unconsented; u.NotifyHoldMax < 0 || u.NotifyHoldMax > Duration(365*24*time.Hour) {
		problems = append(problems, "oidc.impersonation.unconsented.notify_hold_max must be between 0 and 1y")
	}
	if d := o.DPoP; d.ProofMaxAge < 0 || d.ProofMaxAge > Duration(time.Hour) || d.NonceTTL < 0 || d.NonceTTL > Duration(time.Hour) {
		problems = append(problems, "oidc.dpop: proof_max_age and nonce_ttl must be within [0, 1h]")
	}
	for _, f := range [][2]string{{"oidc.dpop.admin_url", o.DPoP.AdminURL}, {"oidc.mtls.endpoint_url", o.MTLS.EndpointURL}} {
		if f[1] != "" && !validOrigin(f[1], c.Dev) {
			problems = append(problems, f[0]+" must be an https origin (http only with dev: true)")
		}
	}
	if t := c.ServiceAccounts.TokenTTL; t <= 0 || t > Duration(time.Hour) {
		problems = append(problems, "service_accounts.token_ttl must be positive and at most 1h")
	}
	if n := c.ServiceAccounts.MaxPerOrg; n < 1 || n > 1000 {
		problems = append(problems, "service_accounts.max_per_org must be between 1 and 1000")
	}
	if p := c.PersonalAccessTokens; p.MaxPerUser < 1 || p.MaxPerUser > 1000 || p.MaxLifetime < 0 {
		problems = append(problems, "personal_access_tokens: max_per_user must be between 1 and 1000 and max_lifetime must not be negative")
	}
	if m := c.Authz.BatchCheckMax; m < 1 || m > 1000 {
		problems = append(problems, "authz.batch_check_max must be between 1 and 1000")
	}
	if !slices.Contains(KnownOrgCreation, c.Realm.OrgCreation) {
		problems = append(problems, fmt.Sprintf("realm.org_creation: unknown %q (known: %v)", c.Realm.OrgCreation, KnownOrgCreation))
	}
	for _, v := range c.Realm.VerifiedVia {
		if !slices.Contains(KnownVerifiedVia, v) {
			problems = append(problems, fmt.Sprintf("realm.verified_via: unknown %q (known: %v)", v, KnownVerifiedVia))
		}
	}
	if ef := c.Security.EmailFlow; ef.TTL.D() <= 0 || ef.TTL.D() > time.Hour || ef.MaxAttempts < 1 || ef.MaxAttempts > 10 {
		problems = append(problems, "security.email_flow: ttl must be within (0, 1h] and max_attempts within [1, 10]")
	}
	if sf := c.Security.SecondFactor; sf.TTL.D() <= 0 || sf.TTL.D() > time.Hour || sf.MaxAttempts < 1 || sf.MaxAttempts > 10 {
		problems = append(problems, "security.second_factor: ttl must be within (0, 1h] and max_attempts within [1, 10]")
	}
	for _, m := range c.Security.Recovery.Methods {
		if !slices.Contains(KnownRecoveryMethods, m) {
			problems = append(problems, fmt.Sprintf("security.recovery.methods: unknown %q (known: %v)", m, KnownRecoveryMethods))
		}
	}
	if t := c.Security.Recovery.TTL.D(); t <= 0 || t > time.Hour {
		problems = append(problems, "security.recovery.ttl must be within (0, 1h]")
	}
	for _, c := range c.Security.SuspensionCategories {
		if !categoryRE.MatchString(c) || slices.Contains(builtinCategories, c) {
			problems = append(problems, fmt.Sprintf("security.suspension_categories: %q must match %s and not be built in %v", c, categoryRE, builtinCategories))
		}
	}
	// OWASP の下限（m=19MiB, t=2）。開発用の構成では、テストのために軽くできる。
	if a := c.Security.Password.Argon2; a.MemoryKiB > 1<<21 || a.Iterations > 16 || a.Parallelism < 1 || a.Parallelism > 16 ||
		a.MemoryKiB < 8 || a.Iterations < 1 || (!c.Dev && (a.MemoryKiB < 19*1024 || a.Iterations < 2)) {
		problems = append(problems, "security.password.argon2: memory_kib must be within [19456, 2097152], iterations within [2, 16] and parallelism within [1, 16]")
	}
	if l := c.Security.Login; l.MinResponseTime.D() < 0 || l.MinResponseTime.D() > 5*time.Second {
		problems = append(problems, "security.login.min_response_time must be within [0, 5s]")
	}
	if rl := c.Security.Login.RateLimit; rl.PerIP < 0 || rl.PerAccount < 0 || rl.PerAccountTotal < 0 || ((rl.PerIP > 0 || rl.PerAccount > 0 || rl.PerAccountTotal > 0) && rl.Window.D() <= 0) {
		problems = append(problems, "security.login.rate_limit: limits must not be negative and window must be positive")
	}
	if rl := c.Security.Login.RateLimit; rl.PerAccount > 0 && rl.PerAccountTotal > 0 && rl.PerAccountTotal < rl.PerAccount {
		problems = append(problems, "security.login.rate_limit.per_account_total must be at least per_account")
	}
	if err := warning.Validate(c.WarningActions()); err != nil {
		problems = append(problems, "security."+err.Error())
	}
	if _, err := time.LoadLocation(c.Realm.Timezone); err != nil {
		problems = append(problems, fmt.Sprintf("realm.timezone: %v", err))
	}
	for key, r := range map[string]DurationRule{
		"session.absolute_lifetime": c.Security.Session.AbsoluteLifetime,
		"session.idle_timeout":      c.Security.Session.IdleTimeout,
		"session.max_auth_age":      c.Security.Session.MaxAuthAge,
	} {
		if err := r.Rule(key).Validate(); err != nil {
			problems = append(problems, err.Error())
		}
		if r.Min.D() <= 0 {
			problems = append(problems, fmt.Sprintf("security.%s.min must be positive", key))
		}
	}
	if c.Security.Session.ValidityMaxDelay.D() <= 0 {
		problems = append(problems, "security.session.validity_max_delay must be positive")
	}
	problems = append(problems, c.Security.Session.validateLifetime()...)
	if _, ok := id.Generators[c.IDs.Internal]; !ok {
		problems = append(problems, fmt.Sprintf("ids.internal: unknown generator %q", c.IDs.Internal))
	}
	// 外部 ID に時刻の読める方式は使わない。
	if _, ok := id.Generators[c.IDs.External]; !ok || c.IDs.External == "uuidv7" {
		problems = append(problems, fmt.Sprintf("ids.external: %q is not allowed (use random)", c.IDs.External))
	}
	if ss := c.Security.Session; ss.RotationInterval.D() < 0 || ss.RotationGrace.D() <= 0 {
		problems = append(problems, "security.session.rotation_interval must not be negative and rotation_grace must be positive")
	} else if ss.RotationInterval.D() > 0 && ss.RotationInterval.D() <= ss.RotationGrace.D() {
		problems = append(problems, "security.session.rotation_interval must be longer than rotation_grace")
	}
	if c.Outbox.Interval.D() <= 0 {
		problems = append(problems, "outbox.interval must be positive")
	}
	if c.OrgDomains.Recheck.D() < 0 || c.OrgDomains.Grace.D() < 0 {
		problems = append(problems, "org_domains.recheck and org_domains.grace must not be negative")
	}
	problems = append(problems, c.validatePasskey()...)
	problems = append(problems, c.validateAttestation()...)
	problems = append(problems, c.validateHooks()...)
	problems = append(problems, c.validateEntitlements()...)
	problems = append(problems, c.validateMethods()...)
	problems = append(problems, c.validateLoginProtection()...)
	if len(problems) > 0 {
		return fmt.Errorf("config: %s", strings.Join(problems, "; "))
	}
	return nil
}

// validateLoginProtection はロックアウト・端末の記憶・ログインのリスク・ボット対策の設定を確かめる（ADR 0105）。
func (c Config) validateLoginProtection() []string {
	const day = 24 * time.Hour
	var problems []string
	l := c.Security.Lockout
	if l.Threshold < 1 || l.Window.D() <= 0 || l.LockDuration.D() <= 0 || l.MaxLockDuration.D() < l.LockDuration.D() || l.MaxLockDuration.D() > 30*day {
		problems = append(problems, "security.lockout: threshold must be positive, window and lock_duration positive, and max_lock_duration within [lock_duration, 30d]")
	}
	if l.DelayAfter < 0 || (l.DelayAfter > 0 && (l.BaseDelay.D() <= 0 || l.MaxDelay.D() < l.BaseDelay.D() || l.MaxDelay.D() > time.Hour)) {
		problems = append(problems, "security.lockout: delay_after must not be negative, and base_delay positive with max_delay within [base_delay, 1h]")
	}
	if d := c.Security.Devices; d.CookieTTL.D() <= 0 || d.CookieTTL.D() > 400*day || d.MaxPerUser < 1 || d.MaxPerUser > 1000 {
		problems = append(problems, "security.devices: cookie_ttl must be within (0, 400d] and max_per_user within [1, 1000]")
	}
	if t := c.Security.Takeover.BlockTTL.D(); t <= 0 || t > 400*day {
		problems = append(problems, "security.takeover.block_ttl must be within (0, 400d]")
	}
	if t := c.Security.Takeover.StaleAfter.D(); t < 0 || t > 400*day {
		problems = append(problems, "security.takeover.stale_after must be within [0, 400d]")
	}
	if rc := c.Security.RiskConfirmation; rc.Window.D() <= 0 || rc.Window.D() > 90*day || rc.CredentialAge.D() < 0 || rc.CredentialAge.D() > 400*day {
		problems = append(problems, "security.risk_confirmation: window must be within (0, 90d] and credential_age within [0, 400d]")
	}
	r := c.Security.LoginRisk
	for name, v := range map[string]int{"new_device_score": r.NewDeviceScore, "unconfirmed_device_score": r.UnconfirmedDeviceScore,
		"new_country_score": r.NewCountryScore, "new_asn_score": r.NewASNScore, "impossible_travel_score": r.ImpossibleTravelScore} {
		if v < 0 || v > 100 {
			problems = append(problems, fmt.Sprintf("security.login_risk.%s must be within [0, 100]", name))
		}
	}
	if r.MaxSpeedKmh < 1 {
		problems = append(problems, "security.login_risk.max_speed_kmh must be positive")
	}
	sb := c.Security.SessionBinding
	if sb.Window.D() <= 0 || sb.MaxNetworks < 2 {
		problems = append(problems, "security.session_binding: window must be positive and max_networks at least 2")
	}
	if _, err := sb.IgnorePrefixes(); err != nil {
		problems = append(problems, err.Error())
	}
	if p := sb.Profile; p.Enabled && (p.MinObservations < 1 || p.MaxNetworks < 1 || p.MaxBrowsers < 1 || p.Retention.D() <= 0) {
		problems = append(problems, "security.session_binding.profile: min_observations, max_networks, max_browsers and retention must be positive")
	}
	for _, name := range slices.Sorted(maps.Keys(sb.Signals())) {
		sig := sb.Signals()[name]
		if sig.Score < 0 || sig.Score > 100 {
			problems = append(problems, fmt.Sprintf("security.session_binding.%s.score must be within [0, 100]", name))
		}
		for _, a := range sig.Actions {
			if !slices.Contains(KnownSessionBindingActions, a) {
				problems = append(problems, fmt.Sprintf("security.session_binding.%s.actions: unknown value %q (known: %v)", name, a, KnownSessionBindingActions))
			}
		}
	}
	if ah := c.Security.AccessHistory; ah.Retention.D() <= 0 || ah.Interval.D() <= 0 || ah.Batch < 1 || ah.Batch > 10000 {
		problems = append(problems, "security.access_history: retention and interval must be positive and batch within [1, 10000]")
	}
	b := c.Security.BotProtection
	if !slices.Contains(KnownBotModes, b.Mode) {
		problems = append(problems, fmt.Sprintf("security.bot_protection.mode: unknown value %q (known: %v)", b.Mode, KnownBotModes))
	}
	if b.AfterFailures < 1 || b.Window.D() <= 0 {
		problems = append(problems, "security.bot_protection: after_failures and window must be positive")
	}
	return problems
}

// validOrigin は u が https のオリジン（dev なら http も）かを返す。
func validOrigin(u string, dev bool) bool {
	p, err := url.Parse(u)
	schemeOK := err == nil && (p.Scheme == "https" || (dev && p.Scheme == "http"))
	return schemeOK && p.Host != "" && p.User == nil && p.RawQuery == "" && !p.ForceQuery && p.Fragment == "" && (p.Path == "" || p.Path == "/")
}
