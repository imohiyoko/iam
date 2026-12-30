// Package oauth は外部の OAuth / OIDC プロバイダによる登録とログインを行う（design.md 4.1、9.4）。
//
// セキュリティ上重要なコード（13.2）。不変条件（13.5）：
//   - 認可コード + PKCE（S256）。state と nonce は毎回の乱数で、要求したフロー（Cookie か API の応答で渡す
//     フロー ID）に結び付け、1回限り
//   - ID トークンはトークンエンドポイントから TLS で直接受け取り、署名の検証は TLS で代替する
//     （OIDC Core 3.1.3.7）。iss、aud、azp、exp、iat、nonce は必ず確かめる
//   - 識別は (connection, provider_subject)。未ログインでメールが一致しても自動リンクしない（4.2）
//   - プロバイダが確認済みとしたメールだけを、確認済み（oauth_provider）として登録に使う
package oauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/warning"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/pii"
	"github.com/imohiyoko/iam/shared/port"
)

// ErrAuthFailed は失敗。理由は外部に返さない（4.9）。
var ErrAuthFailed = errs.WithCode(errs.KindUnauthenticated, errs.CodeAuthenticationFailed, "oauth flow failed")

// ErrAccountExists は、プロバイダが確認済みとしたメールが別のユーザーで登録済みであること。
// 自動リンクはしない（4.2）。本人はプロバイダでメールの所有を示したので、理由を返してよい（ADR 0046）。
var ErrAccountExists = errs.New(errs.KindConflict, "an account with this email already exists; log in and link the provider")

// ErrEmailUnverified は、未登録で、プロバイダがメールを確認済みとしていないこと（登録に使えない）。
var ErrEmailUnverified = errs.New(errs.KindInvalid, "the provider has not verified the email address")

// ErrSSODomainNotVerified は、Org 専用 SSO の登録で、プロバイダが返したアドレスのドメインを Org が証明していないこと
// （ADR 0077）。本人確認の後なので理由を返してよい。
var ErrSSODomainNotVerified = errs.WithCode(errs.KindInvalid, "email_domain_not_verified", "the org has not verified the email domain")

// ErrQuotaExceeded は、Org 専用 SSO の登録で、Org の Quota が足りないこと（errors.Is で比べる）。
var ErrQuotaExceeded = &errs.Error{Kind: errs.KindConflict, Code: errs.CodeQuotaExceeded}

// ErrNotManagedByOwner は、Org 専用 SSO の connection を、その Org の管理ユーザーでない人が連携しようとしたこと（ADR 0077）。
var ErrNotManagedByOwner = errs.WithCode(errs.KindFailedPrecondition, "not_managed_by_org", "the connection belongs to an org that does not manage this user")

// Type は connections.type。
const Type = "oidc"

// Config は connections.config（JSON）。
type Config struct {
	// Issuers は ID トークンの iss として受け入れる値。
	Issuers      []string `json:"issuers"`
	AuthURL      string   `json:"auth_url"`
	TokenURL     string   `json:"token_url"`
	ClientID     string   `json:"client_id"`
	Scopes       []string `json:"scopes"`
	RedirectURIs []string `json:"redirect_uris"` // 戻り先の許可リスト。先頭が既定
	// ClientSecret は pii.Crypter.Seal で封をしたクライアントシークレット（平文を DB に置かない）。
	ClientSecret []byte `json:"client_secret_sealed"`
	// Extra は認可リクエストに足すパラメータ（Google の prompt など）。
	Extra map[string]string `json:"extra,omitempty"`
}

// Presets はよく使うプロバイダの既定値。
var Presets = map[string]Config{
	"google": { // #nosec G101 -- 公開のエンドポイントで、秘密は含まない
		Issuers:  []string{"https://accounts.google.com", "accounts.google.com"},
		AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL: "https://oauth2.googleapis.com/token",
		Scopes:   []string{"openid", "email"},
	},
}

const secretPurpose = "connection.client_secret"

// Validate は設定を確かめる。dev でなければ URL は https に限る。
func (c Config) Validate(dev bool) error {
	var problems []string
	for name, u := range map[string]string{"auth_url": c.AuthURL, "token_url": c.TokenURL} {
		if !okURL(u, dev) {
			problems = append(problems, name+" must be an https URL")
		}
	}
	if len(c.RedirectURIs) == 0 {
		problems = append(problems, "redirect_uris is required")
	}
	for _, u := range c.RedirectURIs {
		if !okURL(u, dev) {
			problems = append(problems, fmt.Sprintf("redirect_uri %q must be an https URL", u))
		}
	}
	if len(c.Issuers) == 0 || c.ClientID == "" || len(c.ClientSecret) == 0 {
		problems = append(problems, "issuers, client_id and client secret are required")
	}
	if !slices.Contains(c.Scopes, "openid") {
		problems = append(problems, "scopes must include openid")
	}
	if len(problems) > 0 {
		return errs.New(errs.KindInvalid, "oauth connection: %s", strings.Join(problems, "; "))
	}
	return nil
}

func okURL(s string, dev bool) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && u.Fragment == "" && (u.Scheme == "https" || (dev && u.Scheme == "http"))
}

// Service は OAuth のフローを扱う。
type Service struct {
	Storage  port.Storage
	Cache    port.EphemeralStore
	Crypter  *pii.Crypter
	Clock    clock.Clock
	Accounts *account.Service
	Sessions *session.Manager
	// HTTP はトークンエンドポイントへの接続。nil なら既定（リダイレクトを追わない、10 秒で打ち切る）。
	HTTP *http.Client
	Dev  bool
	TTL  time.Duration // フローの期限。既定 10 分
	Log  *slog.Logger
	// OrgSSO は Org 専用 SSO（ADR 0077）での登録を Org に引き渡す。nil なら Org 専用の connection を使えない。
	OrgSSO OrgSSO
	// OrgRedirectURI は Org 専用の connection の戻り先（ホスト型ログイン画面の /login/oauth/callback）。Org は選べない。
	OrgRedirectURI string
	// Resolver は Org 専用の connection のトークンエンドポイントの名前解決（SSRF 対策。nil なら net.DefaultResolver）。
	Resolver Resolver
	// AllowPrivateNetworks は Org 専用の connection の宛先を確かめない（開発・テストだけ）。
	AllowPrivateNetworks bool
}

// OrgSSO は Org 専用 SSO の登録で Org の側が行うこと（authn/org が実装する）。
type OrgSSO interface {
	// SSODomainVerified は email（正規化済み）のドメインを Org（内部 ID）が証明済みかを返す。
	SSODomainVerified(ctx context.Context, tx port.Tx, realmID, orgID, email string) (bool, error)
	// AdmitSSO は Org 専用 SSO で登録したユーザーを、その Org の管理ユーザーとメンバーにする。
	AdmitSSO(ctx context.Context, tx port.Tx, orgID string, u port.User, emailID, requestID string) error
	// SSOSucceeded は Org 専用の connection でのログインが通ったこと（require_sso を自動でオンにする。ADR 0153）。
	SSOSucceeded(ctx context.Context, tx port.Tx, realmID, orgID, requestID string) error
}

// Client は要求の接続元（監査ログとセッションに残す）。
type Client struct {
	IP, UserAgent, RequestID string
}

// NewConnection はプリセットから connection を作る（運営者の操作。クライアントシークレットは封をして置く）。
func (s *Service) NewConnection(ctx context.Context, realmID, slug, preset, clientID, clientSecret string, redirectURIs []string) (port.Connection, error) {
	cfg, ok := Presets[preset]
	if !ok {
		return port.Connection{}, errs.New(errs.KindInvalid, "unknown oauth preset %q", preset)
	}
	cfg.ClientID, cfg.RedirectURIs = clientID, redirectURIs
	sealed, err := s.Crypter.Seal(ctx, secretPurpose, []byte(clientSecret))
	if err != nil {
		return port.Connection{}, err
	}
	cfg.ClientSecret = sealed
	if err := cfg.Validate(s.Dev); err != nil {
		return port.Connection{}, err
	}
	b, err := json.Marshal(cfg) // #nosec G117 -- シークレットは Seal で封をしたもの
	if err != nil {
		return port.Connection{}, err
	}
	return port.Connection{ID: id.NewExternal(id.Connection), RealmID: realmID, Slug: slug, Type: Type, Config: b, CreatedAt: s.Clock.Now()}, nil
}

// UpdateConnection は運営者の connection のクライアント ID・戻り先と、clientSecret が nil でなければクライアントシークレットを
// 置き換えた設定を返す（ADR 0097）。slug・種類・プロバイダのエンドポイントは変えない。changed は変わった項目の名前（監査ログ用。
// シークレットは値を比べず、渡されたら含める）。
func (s *Service) UpdateConnection(ctx context.Context, c port.Connection, clientID string, clientSecret *string, redirectURIs []string) (port.Connection, []string, error) {
	if c.Type != Type {
		return port.Connection{}, nil, errs.New(errs.KindInvalid, "connection %s is not an oauth connection", c.ID)
	}
	if clientSecret != nil && *clientSecret == "" {
		return port.Connection{}, nil, errs.New(errs.KindInvalid, "oauth connection: client secret must not be empty")
	}
	if len(redirectURIs) > 20 || slices.ContainsFunc(append([]string{clientID, deref(clientSecret)}, redirectURIs...), func(v string) bool { return len(v) > 2048 }) {
		return port.Connection{}, nil, errs.New(errs.KindInvalid, "oauth connection: value too long")
	}
	var cfg Config
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return port.Connection{}, nil, fmt.Errorf("oauth: connection %s: %w", c.ID, err)
	}
	var changed []string
	if cfg.ClientID != clientID {
		changed = append(changed, "client_id")
	}
	if !slices.Equal(cfg.RedirectURIs, redirectURIs) {
		changed = append(changed, "redirect_uris")
	}
	cfg.ClientID, cfg.RedirectURIs = clientID, slices.Clone(redirectURIs)
	if clientSecret != nil {
		sealed, err := s.Crypter.Seal(ctx, secretPurpose, []byte(*clientSecret))
		if err != nil {
			return port.Connection{}, nil, err
		}
		cfg.ClientSecret = sealed
		changed = append(changed, "client_secret")
	}
	if err := cfg.Validate(s.Dev); err != nil {
		return port.Connection{}, nil, err
	}
	b, err := json.Marshal(cfg) // #nosec G117 -- シークレットは Seal で封をしたもの
	if err != nil {
		return port.Connection{}, nil, err
	}
	c.Config = b
	return c, changed, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (s *Service) connection(ctx context.Context, realmID, slug string) (port.Connection, Config, error) {
	var c port.Connection
	err := s.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		c, err = tx.Connections().GetBySlug(ctx, realmID, slug)
		return err
	})
	if err != nil {
		return port.Connection{}, Config{}, err
	}
	if c.Type != Type || (c.OwnerOrgID != "" && s.OrgSSO == nil) {
		return port.Connection{}, Config{}, errs.New(errs.KindNotFound, "connection %s is not an oauth connection", slug)
	}
	var cfg Config
	if err := json.Unmarshal(c.Config, &cfg); err != nil {
		return port.Connection{}, Config{}, fmt.Errorf("oauth: connection %s: %w", slug, err)
	}
	return c, cfg, cfg.Validate(s.Dev)
}

// state はフローの状態。EphemeralStore に封をして置く。
type state struct {
	RealmID      string    `json:"realm_id"`
	ConnectionID string    `json:"connection_id"`
	FlowHash     []byte    `json:"flow_hash"`
	Verifier     string    `json:"verifier"`
	Nonce        string    `json:"nonce"`
	RedirectURI  string    `json:"redirect_uri"`
	ExpiresAt    time.Time `json:"expires_at"`
	// LinkUserID は連携のフローで、連携先のユーザー（内部 ID）。空ならログイン・登録のフロー（4.2）。
	LinkUserID string `json:"link_user_id,omitempty"`
}

const sealPurpose = "flow.oauth"

func digest(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func stateKey(st string) string {
	return "flow:oauth:v1:" + base64.RawURLEncoding.EncodeToString(digest(st))
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (s *Service) ttl() time.Duration {
	if s.TTL <= 0 {
		return 10 * time.Minute
	}
	return s.TTL
}

// Started は開始したフロー。FlowID は要求した側にだけ渡す秘密。
type Started struct {
	FlowID           string
	AuthorizationURL string
	ExpiresAt        time.Time
}

// Start はフローを始め、プロバイダの認可 URL を返す。redirectURI が空なら既定の戻り先。
func (s *Service) Start(ctx context.Context, realmID, slug, redirectURI string) (Started, error) {
	return s.start(ctx, realmID, slug, redirectURI, "")
}

// StartLink は、ログイン済みのユーザー（内部 ID）に外部 ID を連携するフローを始める（4.2）。
func (s *Service) StartLink(ctx context.Context, realmID, slug, redirectURI, userID string) (Started, error) {
	if userID == "" {
		return Started{}, errors.New("oauth: link requires a user")
	}
	return s.start(ctx, realmID, slug, redirectURI, userID)
}

func (s *Service) start(ctx context.Context, realmID, slug, redirectURI, linkUserID string) (Started, error) {
	c, cfg, err := s.connection(ctx, realmID, slug)
	if err != nil {
		return Started{}, err
	}
	if linkUserID != "" && c.OwnerOrgID != "" {
		// Org 専用の connection は、その Org の管理ユーザーだけが使える（Org の IdP がなりすませる相手を限る。ADR 0077）。
		if err := s.managedByOwner(ctx, realmID, c, linkUserID); err != nil {
			return Started{}, err
		}
	}
	if redirectURI == "" {
		redirectURI = cfg.RedirectURIs[0]
	} else if !slices.Contains(cfg.RedirectURIs, redirectURI) {
		return Started{}, errs.New(errs.KindInvalid, "redirect_uri is not allowed for this connection")
	}
	var tokens [4]string // flow ID、state、PKCE の verifier、nonce
	for i := range tokens {
		if tokens[i], err = randomToken(); err != nil {
			return Started{}, err
		}
	}
	flowID, st, verifier, nonce := tokens[0], tokens[1], tokens[2], tokens[3]
	now := s.Clock.Now()
	data := state{RealmID: realmID, ConnectionID: c.ID, FlowHash: digest(flowID), Verifier: verifier, Nonce: nonce,
		RedirectURI: redirectURI, ExpiresAt: now.Add(s.ttl()), LinkUserID: linkUserID}
	b, err := json.Marshal(data)
	if err != nil {
		return Started{}, err
	}
	sealed, err := s.Crypter.Seal(ctx, sealPurpose, b)
	if err != nil {
		return Started{}, err
	}
	if err := s.Cache.Set(ctx, stateKey(st), sealed, s.ttl()); err != nil {
		return Started{}, err
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {cfg.ClientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {strings.Join(cfg.Scopes, " ")},
		"state":                 {st},
		"nonce":                 {nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	for k, v := range cfg.Extra {
		if q.Get(k) == "" {
			q.Set(k, v)
		}
	}
	u, _ := url.Parse(cfg.AuthURL) // Validate で確かめ済み
	if u.RawQuery != "" {
		u.RawQuery += "&"
	}
	u.RawQuery += q.Encode()
	return Started{FlowID: flowID, AuthorizationURL: u.String(), ExpiresAt: data.ExpiresAt}, nil
}

// Complete はプロバイダからの戻り（state、code）を受ける。
type Complete struct {
	FlowID, State, Code string
	Client              Client
	// ReplaceToken は同じブラウザが持っていた古いセッションのトークン（session.Issue を参照）。
	ReplaceToken string
}

// Result はログイン（または登録）の結果。
type Result struct {
	Session session.Issued
	UserID  string // 公開 ID
	Created bool
}

// Complete はフローを完了し、ログインさせる（未登録で、確認済みのメールがあれば登録する）。
// 失敗は ErrAuthFailed。ErrAccountExists と ErrEmailUnverified は本人確認の後なので理由を返す。
func (s *Service) Complete(ctx context.Context, realmID string, in Complete) (Result, error) {
	out, err := s.complete(ctx, realmID, in)
	if err != nil {
		s.RecordFailure(ctx, realmID, methodOAuth, in.Client, err)
		return Result{}, DiscloseLogin(err)
	}
	return out, nil
}

// DiscloseLogin は外部 IdP でのログインの失敗のうち、外に返してよいものを返す（それ以外は ErrAuthFailed。4.9）。
// メール・ドメイン・Quota・ログインの可否は、本人確認の後なので理由を返す。
func DiscloseLogin(err error) error {
	if errors.Is(err, ErrAccountExists) || errors.Is(err, ErrEmailUnverified) || errors.Is(err, ErrSSODomainNotVerified) || errors.Is(err, ErrQuotaExceeded) {
		return err
	}
	if denied, ok := errors.AsType[errs.Denial](err); ok {
		return denied
	}
	return ErrAuthFailed
}

// DiscloseLink は連携の失敗のうち、外に返してよいものを返す（それ以外は ErrAuthFailed）。
func DiscloseLink(err error) error {
	if errors.Is(err, ErrIdentityExists) || errors.Is(err, ErrNotManagedByOwner) {
		return err
	}
	return ErrAuthFailed
}

// methodOAuth は監査ログの method。
const methodOAuth = "oauth"

func (s *Service) complete(ctx context.Context, realmID string, in Complete) (Result, error) {
	conn, c, err := s.finish(ctx, realmID, in, "")
	if err != nil {
		return Result{}, err
	}
	return s.LoginFederated(ctx, realmID, conn, c.federated(), in.Client, in.ReplaceToken)
}

// Federated は外部 IdP（OIDC・SAML）で確かめた本人の属性。
type Federated struct {
	// Subject は IdP での識別子（OIDC の sub、SAML の NameID）。外部 ID は (connection, Subject) で見分ける。
	Subject string
	Email   string
	// EmailVerified は IdP がメールを確認済みとしたか。Org 専用 SSO では、加えて Org が証明したドメインに限る。
	EmailVerified bool
	// Method は監査ログの method（oauth、saml、ldap）。
	Method string
	// AMR はセッションの amr。空なら fed（外部 IdP に任せた認証）。LDAP のバインド認証のように、iam がパスワードを
	// 確かめたものは pwd にする（ADR 0102）。
	AMR []string
}

func (c claims) federated() Federated {
	return Federated{Subject: c.Subject, Email: c.Email, EmailVerified: bool(c.EmailVerified), Method: methodOAuth}
}

// ErrIdentityExists は、外部 ID が既に別のユーザー（または同じユーザー）に紐付いていること。
// 本人はプロバイダで外部 ID の所有を示したので、理由を返してよい。
var ErrIdentityExists = errs.WithCode(errs.KindConflict, "identity_exists", "the provider account is already linked")

// CompleteLink はプロバイダからの戻りで、ログイン済みのユーザー（内部 ID）に外部 ID を紐付ける。
// フローを始めたユーザーと違えば ErrAuthFailed。メールは足さない（足すには所有確認のフローを使う）。
func (s *Service) CompleteLink(ctx context.Context, realmID, userID string, in Complete) (port.Identity, error) {
	ident, err := s.completeLink(ctx, realmID, userID, in)
	if err != nil {
		out := DiscloseLink(err)
		if out == ErrAuthFailed {
			s.RecordFailure(ctx, realmID, methodOAuth, in.Client, err)
		}
		return port.Identity{}, out
	}
	return ident, nil
}

func (s *Service) completeLink(ctx context.Context, realmID, userID string, in Complete) (port.Identity, error) {
	if userID == "" {
		return port.Identity{}, errors.New("link requires a user")
	}
	conn, c, err := s.finish(ctx, realmID, in, userID)
	if err != nil {
		return port.Identity{}, err
	}
	return s.LinkFederated(ctx, realmID, userID, conn, c.federated(), in.Client)
}

// LinkFederated は、確かめた外部 ID をログイン済みのユーザー（内部 ID）に紐付ける（OIDC・SAML の共通の部分）。
// Org 専用 SSO の connection は、その Org の管理ユーザーにだけ紐付ける（ADR 0077）。
func (s *Service) LinkFederated(ctx context.Context, realmID, userID string, conn port.Connection, f Federated, cl Client) (port.Identity, error) {
	if userID == "" {
		return port.Identity{}, errors.New("link requires a user")
	}
	if conn.OwnerOrgID != "" && s.OrgSSO == nil {
		return port.Identity{}, errors.New("org connections are disabled")
	}
	if f.Subject == "" || len(f.Subject) > 255 {
		return port.Identity{}, errors.New("invalid subject")
	}
	var ident port.Identity
	err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		switch _, err := tx.Identities().GetBySubject(ctx, realmID, conn.ID, f.Subject); {
		case err == nil:
			return ErrIdentityExists
		case !errors.Is(err, errs.NotFound):
			return err
		}
		u, err := tx.Users().Get(ctx, realmID, userID)
		if err != nil {
			return err
		}
		if conn.OwnerOrgID != "" && u.ManagedOrgID != conn.OwnerOrgID {
			return ErrNotManagedByOwner
		}
		ident = port.Identity{ID: id.New(id.Identity), PublicID: id.NewExternal(id.Identity), RealmID: realmID, UserID: u.ID,
			ConnectionID: conn.ID, ProviderSubject: f.Subject, CreatedAt: s.Clock.Now()}
		if err := tx.Identities().Create(ctx, ident); err != nil {
			if errors.Is(err, errs.Conflict) {
				return ErrIdentityExists
			}
			return err
		}
		_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{
			Type: "identity.linked", Result: audit.ResultSuccess, RealmID: realmID, Actor: audit.Actor{Type: "user", ID: u.PublicID},
			IP: cl.IP, UserAgent: cl.UserAgent, RequestID: cl.RequestID,
			Details: map[string]any{"connection_id": conn.ID, "identity_id": ident.PublicID, "user_id": u.PublicID},
		})
		return err
	})
	return ident, err
}

// finish はフローの状態を取り出して確かめ、認可コードを ID トークンのクレームに替える。
// linkUserID が空ならログイン・登録のフローだけ、空でなければそのユーザーの連携のフローだけを受け付ける。
func (s *Service) finish(ctx context.Context, realmID string, in Complete, linkUserID string) (port.Connection, claims, error) {
	if in.FlowID == "" || in.State == "" || in.Code == "" {
		return port.Connection{}, claims{}, errors.New("flow id, state and code are required")
	}
	// 1回限り：取り出せた要求だけが続ける。
	b, ok, err := s.Cache.Take(ctx, stateKey(in.State))
	if err != nil {
		return port.Connection{}, claims{}, err
	}
	if !ok {
		return port.Connection{}, claims{}, errors.New("unknown or used state")
	}
	pt, err := s.Crypter.Open(ctx, sealPurpose, b)
	if err != nil {
		return port.Connection{}, claims{}, err
	}
	var st state
	if err := json.Unmarshal(pt, &st); err != nil {
		return port.Connection{}, claims{}, err
	}
	now := s.Clock.Now()
	if st.RealmID != realmID || !now.Before(st.ExpiresAt) {
		return port.Connection{}, claims{}, errors.New("flow expired or in another realm")
	}
	if subtle.ConstantTimeCompare(st.FlowHash, digest(in.FlowID)) != 1 {
		return port.Connection{}, claims{}, errors.New("state is bound to another flow")
	}
	if st.LinkUserID != linkUserID {
		return port.Connection{}, claims{}, errors.New("flow is for another purpose or user")
	}

	var conn port.Connection
	if err := s.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		conn, err = tx.Connections().Get(ctx, realmID, st.ConnectionID)
		return err
	}); err != nil {
		return port.Connection{}, claims{}, err
	}
	var cfg Config
	if err := json.Unmarshal(conn.Config, &cfg); err != nil {
		return port.Connection{}, claims{}, err
	}
	if err := cfg.Validate(s.Dev); err != nil {
		return port.Connection{}, claims{}, err
	}
	if conn.OwnerOrgID != "" && s.OrgSSO == nil {
		return port.Connection{}, claims{}, errors.New("org connections are disabled")
	}
	c, err := s.exchange(ctx, cfg, st, in.Code, now, conn.OwnerOrgID != "")
	if err != nil {
		return port.Connection{}, claims{}, err
	}
	return conn, c, nil
}

// claims は ID トークンのうち使うもの。
type claims struct {
	Issuer        string   `json:"iss"`
	Subject       string   `json:"sub"`
	Audience      audience `json:"aud"`
	AuthorizedBy  string   `json:"azp"`
	Expiry        int64    `json:"exp"`
	IssuedAt      int64    `json:"iat"`
	Nonce         string   `json:"nonce"`
	Email         string   `json:"email"`
	EmailVerified flexBool `json:"email_verified"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// flexBool は true と "true" の両方を読む（プロバイダによって文字列で返す）。
type flexBool bool

func (f *flexBool) UnmarshalJSON(b []byte) error {
	switch string(b) {
	case "true", `"true"`:
		*f = true
	case "false", `"false"`, "null":
		*f = false
	default:
		return fmt.Errorf("invalid boolean %s", b)
	}
	return nil
}

// maxSkew は iat に許す時刻のずれ。
const maxSkew = 5 * time.Minute

const maxResponse = 1 << 20

func (s *Service) httpClient() *http.Client {
	c := &http.Client{Timeout: exchangeTimeout}
	if s.HTTP != nil {
		// 注入されたクライアント（テストの TLS など）の設定は保ちつつ、リダイレクトは必ず追わない
		// （client_secret を含むフォームを 307/308 で別の URL に送り直さないため）。
		cp := *s.HTTP
		c = &cp
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

// exchangeTimeout はトークンエンドポイントへの問い合わせの上限。
const exchangeTimeout = 10 * time.Second

// exchange は認可コードをトークンエンドポイントで ID トークンに替え、クレームを確かめる。
// owned（Org 専用の connection）なら、トークンエンドポイントは公開のアドレスに限る（orgClient）。
func (s *Service) exchange(ctx context.Context, cfg Config, st state, code string, now time.Time, owned bool) (claims, error) {
	secret, err := s.Crypter.Open(ctx, secretPurpose, cfg.ClientSecret)
	if err != nil {
		return claims{}, fmt.Errorf("client secret: %w", err)
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {st.RedirectURI},
		"client_id":     {cfg.ClientID},
		"client_secret": {string(secret)},
		"code_verifier": {st.Verifier},
	}
	// 注入されたクライアントにタイムアウトが無くても、プロバイダが応答しないまま待ち続けないようにする。
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return claims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := s.httpClient()
	if owned {
		if client, err = s.orgClient(ctx, req); err != nil {
			return claims{}, err
		}
	}
	resp, err := client.Do(req) // #nosec G704 -- token_url は Validate で https に限り、Org が設定したものは公開のアドレスに限る
	if err != nil {
		return claims{}, fmt.Errorf("token endpoint: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return claims{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return claims{}, fmt.Errorf("token endpoint: status %d", resp.StatusCode)
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.IDToken == "" {
		return claims{}, errors.New("token endpoint: no id_token")
	}
	// 署名の検証は TLS で代替する（トークンエンドポイントから直接受け取ったため。OIDC Core 3.1.3.7）。
	parts := strings.Split(tok.IDToken, ".")
	if len(parts) != 3 {
		return claims{}, errors.New("id_token: malformed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return claims{}, errors.New("id_token: malformed payload")
	}
	var c claims
	dec := json.NewDecoder(bytes.NewReader(payload))
	if err := dec.Decode(&c); err != nil {
		return claims{}, fmt.Errorf("id_token: %w", err)
	}
	switch {
	case !slices.Contains(cfg.Issuers, c.Issuer):
		return claims{}, errors.New("id_token: unexpected iss")
	case !slices.Contains(c.Audience, cfg.ClientID):
		return claims{}, errors.New("id_token: aud does not include client_id")
	case (len(c.Audience) > 1 || c.AuthorizedBy != "") && c.AuthorizedBy != cfg.ClientID:
		return claims{}, errors.New("id_token: azp mismatch")
	case !now.Before(time.Unix(c.Expiry, 0)):
		return claims{}, errors.New("id_token: expired")
	case c.IssuedAt == 0 || time.Unix(c.IssuedAt, 0).After(now.Add(maxSkew)):
		return claims{}, errors.New("id_token: invalid iat")
	case subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(st.Nonce)) != 1:
		return claims{}, errors.New("id_token: nonce mismatch")
	case c.Subject == "" || len(c.Subject) > 255:
		return claims{}, errors.New("id_token: invalid sub")
	}
	return c, nil
}

// LoginFederated は (connection, Subject) でユーザーを探してログインさせ、無ければ登録する（OIDC・SAML の共通の部分）。
// Org 専用 SSO の connection では、その Org の管理ユーザーだけがログインでき、その Org に入る（ADR 0077）。
// replaceToken は同じブラウザが持っていた古いセッションのトークン（session.Issue を参照）。
func (s *Service) LoginFederated(ctx context.Context, realmID string, conn port.Connection, f Federated, cl Client, replaceToken string) (Result, error) {
	if conn.OwnerOrgID != "" && s.OrgSSO == nil {
		return Result{}, errors.New("org connections are disabled")
	}
	if f.Subject == "" || len(f.Subject) > 255 {
		return Result{}, errors.New("invalid subject")
	}
	amr, evidence := []string{"fed"}, warning.Evidence{OAuthEmailVerified: new(f.EmailVerified)}
	if len(f.AMR) > 0 {
		// iam が確かめた手段（LDAP のパスワードなど）。外部 IdP のメールの確認の事実は無い。
		amr, evidence = slices.Clone(f.AMR), warning.Evidence{}
	}
	now := s.Clock.Now()
	var out Result
	err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		ident, err := tx.Identities().GetBySubject(ctx, realmID, conn.ID, f.Subject)
		switch {
		case err == nil:
			if ident.RevokedAt != nil {
				return errors.New("identity revoked")
			}
		case errors.Is(err, errs.NotFound):
			if ident, err = s.signup(ctx, tx, realmID, conn, f, cl, now); err != nil {
				return err
			}
			out.Created = true
		default:
			return err
		}
		u, err := tx.Users().Get(ctx, realmID, ident.UserID)
		if err != nil {
			return err
		}
		// Org 専用の connection では、その Org の管理ユーザーだけがログインでき、その Org に入る（ADR 0077）。
		if conn.OwnerOrgID != "" && u.ManagedOrgID != conn.OwnerOrgID {
			return errors.New("user is not managed by the connection's org")
		}
		if _, err := accountstate.Check(ctx, tx, u, now, now); err != nil {
			return err
		}
		is, err := s.Sessions.Issue(ctx, tx, session.Issue{
			RealmID: realmID, UserID: u.ID, AuthMethods: amr, Credentials: []string{ident.ID}, OrgEmail: verifiedEmail(f), OrgID: conn.OwnerOrgID,
			Evidence: evidence,
			IP:       cl.IP, UserAgent: cl.UserAgent, RequestID: cl.RequestID, ReplaceToken: replaceToken,
		})
		if err != nil {
			return err
		}
		out.Session, out.UserID = is, u.PublicID
		if conn.OwnerOrgID != "" {
			if err := s.OrgSSO.SSOSucceeded(ctx, tx, realmID, conn.OwnerOrgID, cl.RequestID); err != nil {
				return err
			}
		}
		_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{
			Type: "login.succeeded", Result: audit.ResultSuccess, RealmID: realmID, Actor: audit.Actor{Type: "user", ID: u.PublicID},
			SessionID: is.Session.ID, IP: cl.IP, UserAgent: cl.UserAgent, RequestID: cl.RequestID,
			Details: map[string]any{"method": f.Method, "connection_id": conn.ID, "signup": out.Created},
		})
		return err
	})
	if err == nil {
		s.Sessions.Committed(ctx, realmID, out.Session)
	}
	return out, err
}

// ProvisionFederated は、外部 ID がまだ紐付いていない本人を、ログインと同じ規則（確認済みのメール、Org 専用の connection では
// Org が証明したドメインに限り、管理ユーザーとメンバーにする。自動リンクはしない）で作り、外部 ID を紐付ける。セッションは作らない
// （ディレクトリの同期の事前の登録。ADR 0102）。呼び出し側のトランザクションで呼ぶ。
func (s *Service) ProvisionFederated(ctx context.Context, tx port.Tx, realmID string, conn port.Connection, f Federated, requestID string) (port.Identity, error) {
	if conn.OwnerOrgID != "" && s.OrgSSO == nil {
		return port.Identity{}, errors.New("org connections are disabled")
	}
	if f.Subject == "" || len(f.Subject) > 255 {
		return port.Identity{}, errors.New("invalid subject")
	}
	return s.signup(ctx, tx, realmID, conn, f, Client{RequestID: requestID}, s.Clock.Now())
}

// signup はプロバイダが確認済みとしたメールでユーザーを作り、外部 ID を紐付ける。
// メールが登録済みなら ErrAccountExists（自動リンクしない）。
func (s *Service) signup(ctx context.Context, tx port.Tx, realmID string, conn port.Connection, c Federated, cl Client, now time.Time) (port.Identity, error) {
	if c.Email == "" || !c.EmailVerified {
		return port.Identity{}, ErrEmailUnverified
	}
	via := port.VerifiedViaOAuthProvider
	if conn.OwnerOrgID != "" {
		// Org 専用 SSO は、Org が証明したドメインのアドレスだけを、その Org の IdP が確認したものとして受け入れる（ADR 0077）。
		addr, err := account.NormalizeEmail(c.Email)
		if err != nil {
			return port.Identity{}, ErrEmailUnverified
		}
		switch ok, err := s.OrgSSO.SSODomainVerified(ctx, tx, realmID, conn.OwnerOrgID, addr); {
		case err != nil:
			return port.Identity{}, err
		case !ok:
			return port.Identity{}, ErrSSODomainNotVerified
		}
		via = port.VerifiedViaSSO
	}
	created, err := s.Accounts.CreateWithEmail(ctx, tx, realmID, c.Email, via, audit.Actor{}, cl.RequestID)
	if errors.Is(err, errs.Conflict) {
		return port.Identity{}, ErrAccountExists
	}
	if err != nil {
		return port.Identity{}, err
	}
	if conn.OwnerOrgID != "" {
		if err := s.OrgSSO.AdmitSSO(ctx, tx, conn.OwnerOrgID, created.User, created.Email.ID, cl.RequestID); err != nil {
			return port.Identity{}, err
		}
	}
	ident := port.Identity{ID: id.New(id.Identity), PublicID: id.NewExternal(id.Identity), RealmID: realmID, UserID: created.User.ID, ConnectionID: conn.ID,
		ProviderSubject: c.Subject, CreatedAt: now}
	if err := tx.Identities().Create(ctx, ident); err != nil {
		return port.Identity{}, err
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{
		Type: "identity.linked", Result: audit.ResultSuccess, RealmID: realmID,
		Actor: audit.Actor{Type: "user", ID: created.User.PublicID}, RequestID: cl.RequestID,
		Details: map[string]any{"connection_id": conn.ID, "user_id": created.User.PublicID},
	})
	return ident, err
}

// RecordFailure は失敗を監査ログに残す（理由は内部向け。6.1）。method は oauth か saml。
func (s *Service) RecordFailure(ctx context.Context, realmID, method string, c Client, cause error) {
	err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{
			Type: "login.failed", Result: audit.ResultFailure, RealmID: realmID, Actor: audit.Actor{Type: "anonymous"},
			IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID,
			Details: map[string]any{"method": method, "reason": cause.Error()},
		})
		return err
	})
	if err != nil {
		s.logger().WarnContext(ctx, "could not record login failure", "error", err)
	}
}

func (s *Service) logger() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

// verifiedEmail はプロバイダが確認済みとしたアドレス（Org の手がかり。4.4）。確認済みでなければ空。
func verifiedEmail(c Federated) string {
	if !c.EmailVerified {
		return ""
	}
	return c.Email
}
