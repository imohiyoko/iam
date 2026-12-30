package provider

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/appaccess"
	"github.com/imohiyoko/iam/authn/attribute"
	"github.com/imohiyoko/iam/authn/hook"
	"github.com/imohiyoko/iam/authn/lifetime"
	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/acr"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/pii"
	"github.com/imohiyoko/iam/shared/port"
)

// 連携先への認可とトークン（design.md 5.1、5.3、ADR 0066）。
//
// 認可コードを交換するたびに認可（Grant）を作り、不透明なアクセストークンと ID トークン（JWT）を返す。認可はログインの系列
// （sid）に結び付き、系列の今のセッションが使えなくなれば（ログアウト・失効・停止・認証情報の無効化・期限）トークンも使えない。

// 対応するスコープ。
const (
	ScopeOpenID = "openid"
	ScopeEmail  = "email"
	// ScopeAttributes はカスタム属性のうち、トークンに載せるもの（フィーチャー custom_attributes。ADR 0080）。
	ScopeAttributes = "attributes"
)

// Scopes は対応するスコープ（Discovery の scopes_supported）。フィーチャーで足すもの（ScopeAttributes）は含まない。
var Scopes = []string{ScopeOpenID, ScopeEmail}

// 既定の寿命。
const (
	DefaultAccessTokenTTL = 10 * time.Minute
	DefaultIDTokenTTL     = time.Hour
	DefaultRefreshTTL     = 30 * 24 * time.Hour
)

// ErrInvalidToken はアクセストークンが使えない（理由は返さない）。
var ErrInvalidToken = errs.WithCode(errs.KindUnauthenticated, "invalid_token", "invalid access token")

// Tokens は認可とトークンを発行・検証する。
type Tokens struct {
	Clock    clock.Clock
	Keys     *Keys
	Sessions *session.Manager
	Accounts *account.Service
	// Orgs は Org の可否と結び付けたメール。フィーチャー org が動いていなければ nil。
	Orgs *org.Service
	// Attributes はカスタム属性。フィーチャー custom_attributes が動いていなければ nil。
	Attributes *attribute.Service
	// Apps は連携先ごとに使える会社・Group・人の絞り込みの確かめ（ADR 0149）。
	Apps appaccess.Checker
	// Hooks はフロー フック（pre_token）。フィーチャー flow_hooks が動いていなければ nil。
	Hooks *hook.Runner
	// TokenExchange は Token Exchange の委任（フィーチャー token_exchange。ADR 0099）が動いているか。
	TokenExchange bool
	// Impersonation はなりすまし。フィーチャー impersonation が動いていなければ nil。
	Impersonation *Impersonation
	// ACR はフィーチャー acr が動いているか（ADR 0093）。偽なら、認可に acr があっても載せない（止めた後の認可を含む）。
	ACR bool
	// ResourceIndicators はフィーチャー resource_indicators（RFC 8707。ADR 0112）が動いているか。偽なら、自前の API に向けた
	// 認可（aud を持つ認可コードの認可）のトークンは使えない（fail-closed）。
	ResourceIndicators bool
	// JWTAccess はフィーチャー jwt_access_tokens が動いているか（ADR 0123）。偽なら JWT のアクセストークンを出さず、受けもしない（fail-closed）。
	JWTAccess bool
	// Offline はフィーチャー offline_access が動いているか（ADR 0126）。偽なら Offline の認可を作らず、作ったものも使えない。
	Offline bool
	// OfflineIdleTTL と OfflineMaxTTL は Offline の認可のリフレッシュトークンの無操作の期限と、認可の寿命（0 なら既定）。
	OfflineIdleTTL, OfflineMaxTTL time.Duration
	// Lifetimes は、認可を結んだ認証の段階ごとの Offline の認可の上限を決める（ADR 0134）。OfflineIdleTTL・OfflineMaxTTL より
	// 短いときだけ効く。nil なら上限を置かない。
	Lifetimes *lifetime.Resolver
	// Issuer は iss（server.public_url）。
	Issuer                               string
	AccessTokenTTL, IDTokenTTL, GrantTTL time.Duration
}

// Issued は token エンドポイントの応答の中身。
type Issued struct {
	AccessToken string
	// RefreshToken は1回だけ使える（使うたびに新しいものに替える。5.1）。
	RefreshToken string
	ExpiresIn    time.Duration
	IDToken      string
	Scopes       []string
	Grant        port.Grant
	// Binding はアクセストークンに結び付けたもの（ADR 0113。JKT があれば token_type は DPoP）。
	Binding Binding
}

func newOpaque(prefix id.Prefix) (tokenID, token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", nil, err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	tokenID = id.NewExternal(prefix)
	h := sha256.Sum256([]byte(secret))
	return tokenID, tokenID + "." + secret, h[:], nil
}

func splitOpaque(token string) (string, []byte, bool) {
	tid, secret, ok := strings.Cut(token, ".")
	// 秘密に "." は含まない。JWT のアクセストークンを "<jti>." で包んで不透明のトークンとして通すことも防ぐ（ADR 0123）。
	if !ok || tid == "" || secret == "" || strings.Contains(secret, ".") {
		return "", nil, false
	}
	h := sha256.Sum256([]byte(secret))
	return tid, h[:], true
}

// Exchange は検証済みの認可コードから認可を作り、トークンを発行する。ログインの系列がもう使えなければ ErrInvalidGrant。
// b は要求で示した DPoP の鍵・クライアント証明書で、トークンに結び付ける（ADR 0113）。認可要求に dpop_jkt があれば、
// 同じ鍵でなければ ErrInvalidGrant（RFC 9449 10）。
func (t *Tokens) Exchange(ctx context.Context, tx port.Tx, cl port.Client, c Code, b Binding, requestID string) (Issued, error) {
	now := t.Clock.Now()
	if c.DPoPJKT != "" && (b.JKT == "" || !(Binding{JKT: c.DPoPJKT}).Satisfies(Binding{JKT: b.JKT})) {
		return Issued{}, ErrInvalidGrant
	}
	_, err := t.lineage(ctx, tx, c.RealmID, c.SID, c.UserID, c.OrgID, c.AMR, now)
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return Issued{}, ErrInvalidGrant
		}
		return Issued{}, err
	}
	g := port.Grant{ID: id.New(id.Grant), RealmID: c.RealmID, ClientID: cl.ID, UserID: c.UserID, OrgID: c.OrgID, SID: c.SID,
		Scopes: withoutOffline(c.Scopes), AuthMethods: c.AMR, AuthTime: c.AuthTime, CreatedAt: now, ExpiresAt: now.Add(ttlOr(t.GrantTTL, DefaultRefreshTTL)),
		ACR: c.SelectedACR}
	if t.offlineScope(cl, c.Scopes) {
		// ログインの系列から切り離す（ADR 0126）。コードを出したときの認証情報を写し、無効化されたら使えなくする。
		creds := c.Credentials
		if creds == nil {
			// 認証情報を記録していないコード（以前に出したもの）。どの認証情報で出したか分からないので交換しない。
			return Issued{}, ErrInvalidGrant
		}
		// コードの後に認証情報が無効になっていれば（変更・削除。まとめての失効はまだ無い認可に届かない）交換しない。
		if err := session.CheckCredentials(ctx, tx, c.RealmID, c.UserID, creds); errors.Is(err, session.ErrInvalid) {
			return Issued{}, ErrInvalidGrant
		} else if err != nil {
			return Issued{}, err
		}
		g.Scopes, g.Offline, g.AuthCredentialIDs = c.Scopes, true, creds
		_, limit, err := t.offlineCap(ctx, tx, g)
		if err != nil {
			return Issued{}, err
		}
		g.ExpiresAt = now.Add(capped(ttlOr(t.OfflineMaxTTL, DefaultOfflineMaxTTL), limit))
	}
	if c.Resource != "" {
		// 自前の API に向けた認可（RFC 8707）。アクセストークンの aud はリソースの URI（ADR 0112）。
		g.Audiences = []string{c.Resource}
		if err := t.resourceAlive(ctx, tx, g, cl); err != nil {
			if errors.Is(err, ErrInvalidToken) {
				return Issued{}, ErrInvalidGrant
			}
			return Issued{}, err
		}
	}
	// 連携先を範囲にした停止（ADR 0130）があるか、この人に連携先が開いていなければ（ADR 0149）、この連携先には認可を出さない。
	if _, err := t.clientAllowedUntil(ctx, tx, g, now, now); errors.Is(err, ErrInvalidToken) {
		return Issued{}, ErrInvalidGrant
	} else if err != nil {
		return Issued{}, err
	}
	if err := tx.Grants().Create(ctx, g); err != nil {
		return Issued{}, err
	}
	out, err := t.issue(ctx, tx, cl, g, c.Nonce, b, now, true)
	if err != nil {
		return Issued{}, err
	}
	u, err := tx.Users().Get(ctx, c.RealmID, c.UserID)
	if err != nil {
		return Issued{}, err
	}
	orgPublicID, err := t.orgPublicID(ctx, tx, c.RealmID, c.OrgID)
	if err != nil {
		return Issued{}, err
	}
	details := map[string]any{"client_id": cl.PublicID, "scopes": c.Scopes}
	if c.Resource != "" {
		details["resource"] = c.Resource
	}
	if c.GrantType != "" {
		details["grant_type"] = c.GrantType
	}
	// 送信者制約（ADR 0113）。
	if b.JKT != "" {
		details["dpop_jkt"] = b.JKT
	}
	if b.X5T != "" {
		details["x5t#S256"] = b.X5T
	}
	_, err = eventlog.Record(ctx, tx, t.Clock, audit.Event{
		Type: "oidc.authorized", Result: audit.ResultSuccess, RealmID: c.RealmID, OrgID: orgPublicID,
		Actor: audit.Actor{Type: "user", ID: u.PublicID}, SessionID: c.SID, SID: c.SID, RequestID: requestID,
		Details: details,
	})
	return out, err
}

// issue はアクセストークンと ID トークンを発行する。refresh なら新しいリフレッシュトークンも発行する。
func (t *Tokens) issue(ctx context.Context, tx port.Tx, cl port.Client, g port.Grant, nonce string, b Binding, now time.Time, refresh bool) (Issued, error) {
	ttl := ttlOr(t.AccessTokenTTL, DefaultAccessTokenTTL)
	var tid, token string
	var hash []byte
	var err error
	if t.JWTAccess && cl.JWTAccessTokens && g.Exchange == "" {
		// JWT のアクセストークン（RFC 9068。ADR 0123）。Token Exchange のトークンは不透明のまま。
		tid = newJWTAccessID()
		if token, err = t.jwtAccessToken(ctx, tx, cl, g, tid, b, now, now.Add(ttl)); err != nil {
			return Issued{}, err
		}
		hash = jwtHash(token)
	} else if tid, token, hash, err = newOpaque(id.AccessToken); err != nil {
		return Issued{}, err
	}
	if err := tx.OIDCTokens().Create(ctx, port.OIDCToken{ID: tid, RealmID: g.RealmID, GrantID: g.ID, Kind: port.TokenAccess, Hash: hash,
		CreatedAt: now, ExpiresAt: now.Add(ttl), JKT: b.JKT, X5T: b.X5T}); err != nil {
		return Issued{}, err
	}
	// openid を含まない認可（OpenID4VCI のウォレット。ADR 0119）には ID トークンを出さない（OIDC Core 3.1.2.1）。
	var idToken string
	if slices.Contains(g.Scopes, ScopeOpenID) {
		if idToken, err = t.idToken(ctx, tx, cl, g, nonce, now); err != nil {
			return Issued{}, err
		}
	}
	out := Issued{AccessToken: token, ExpiresIn: ttl, IDToken: idToken, Scopes: g.Scopes, Grant: g, Binding: b}
	if !refresh {
		return out, nil
	}
	rid, rt, rhash, err := newOpaque(id.RefreshToken)
	if err != nil {
		return Issued{}, err
	}
	rb := refreshBinding(cl, b)
	exp, err := t.refreshExpiry(ctx, tx, g, now)
	if err != nil {
		return Issued{}, err
	}
	if err := tx.OIDCTokens().Create(ctx, port.OIDCToken{ID: rid, RealmID: g.RealmID, GrantID: g.ID, Kind: port.TokenRefresh, Hash: rhash,
		CreatedAt: now, ExpiresAt: exp, JKT: rb.JKT, X5T: rb.X5T}); err != nil {
		return Issued{}, err
	}
	out.RefreshToken = rt
	return out, nil
}

// idToken は ID トークンを作る。
func (t *Tokens) idToken(ctx context.Context, tx port.Tx, cl port.Client, g port.Grant, nonce string, now time.Time) (string, error) {
	claims, err := t.userClaims(ctx, tx, g)
	if err != nil {
		return "", err
	}
	claims["iss"], claims["aud"], claims["azp"] = t.Issuer, cl.PublicID, cl.PublicID
	claims["iat"], claims["exp"] = now.Unix(), now.Add(ttlOr(t.IDTokenTTL, DefaultIDTokenTTL)).Unix()
	claims["auth_time"], claims["amr"], claims["sid"] = g.AuthTime.Unix(), g.AuthMethods, g.SID
	if t.ACR && g.ACR != "" {
		claims["acr"] = g.ACR
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	if err := t.hookClaims(ctx, cl, g, claims); err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return t.Keys.Sign(ctx, tx, g.RealmID, cl.IDTokenAlg, "JWT", payload)
}

// SubjectClaims は、ID トークン以外で本人を連携先に渡すとき（WS-Federation。ADR 0110）のクレーム。中身は ID トークンと同じ
// （sub、org_id、email と attributes）で、email と attributes はスコープの代わりに引数で選ぶ。orgID は Org の内部 ID（空なら Org なし）。
func (t *Tokens) SubjectClaims(ctx context.Context, tx port.Tx, realmID, userID, orgID string, email, attributes bool) (map[string]any, error) {
	g := port.Grant{RealmID: realmID, UserID: userID, OrgID: orgID}
	if email {
		g.Scopes = append(g.Scopes, ScopeEmail)
	}
	if attributes {
		g.Scopes = append(g.Scopes, ScopeAttributes)
	}
	return t.userClaims(ctx, tx, g)
}

// userClaims は sub と、スコープで許したユーザーのクレーム（org_id、attributes、email）を返す。ID トークンと UserInfo で共通。
// メールは Org の文脈で見せてよいもの（Membership に結び付けたメール。4.4）だけ。
func (t *Tokens) userClaims(ctx context.Context, tx port.Tx, g port.Grant) (map[string]any, error) {
	u, err := tx.Users().Get(ctx, g.RealmID, g.UserID)
	if err != nil {
		return nil, err
	}
	claims := map[string]any{"sub": u.PublicID}
	orgPublicID, err := t.orgPublicID(ctx, tx, g.RealmID, g.OrgID)
	if err != nil {
		return nil, err
	}
	if orgPublicID != "" {
		claims["org_id"] = orgPublicID
	}
	if t.Attributes != nil && slices.Contains(g.Scopes, ScopeAttributes) {
		vs, err := t.Attributes.Values(ctx, tx, u, true)
		if err != nil {
			return nil, err
		}
		if len(vs) > 0 {
			claims["attributes"] = vs
		}
	}
	if t.Attributes != nil {
		// 標準クレーム（profile・phone・address。フィーチャー standard_claims。ADR 0127）。
		std, err := t.Attributes.Claims(ctx, tx, u, g.Scopes)
		if err != nil {
			return nil, err
		}
		maps.Copy(claims, std)
	}
	if !slices.Contains(g.Scopes, ScopeEmail) {
		return claims, nil
	}
	e, ok, err := t.email(ctx, tx, g)
	// アドレスを保存しない構成（index_only）では出さない。
	if err != nil || !ok || len(e.Ciphertext) == 0 {
		return claims, err
	}
	addr, err := t.Accounts.EmailAddress(ctx, tx, e)
	if errors.Is(err, pii.ErrShredded) {
		return claims, nil
	}
	if err != nil {
		return nil, err
	}
	claims["email"], claims["email_verified"] = addr, e.VerifiedAt != nil
	return claims, nil
}

func (t *Tokens) email(ctx context.Context, tx port.Tx, g port.Grant) (port.UserEmail, bool, error) {
	if g.OrgID != "" {
		m, err := tx.Memberships().GetByUserOrg(ctx, g.RealmID, g.UserID, g.OrgID)
		if errors.Is(err, errs.NotFound) {
			return port.UserEmail{}, false, nil
		}
		if err != nil {
			return port.UserEmail{}, false, err
		}
		e, err := org.BoundEmail(ctx, tx, m)
		if errors.Is(err, errs.NotFound) {
			return port.UserEmail{}, false, nil
		}
		return e, err == nil, err
	}
	es, err := tx.Emails().ListByUser(ctx, g.RealmID, g.UserID)
	if err != nil {
		return port.UserEmail{}, false, err
	}
	for _, e := range es {
		if e.IsPrimary {
			return e, true, nil
		}
	}
	return port.UserEmail{}, false, nil
}

func (t *Tokens) orgPublicID(ctx context.Context, tx port.Tx, realmID, orgID string) (string, error) {
	if orgID == "" {
		return "", nil
	}
	o, err := tx.Orgs().Get(ctx, realmID, orgID)
	if err != nil {
		return "", err
	}
	return o.PublicID, nil
}

// alive は認可の元になったログインの系列と、認可した Org がまだ使えるかを確かめる。使えなければ ErrInvalidToken。
// 次に状態が変わる時刻（キャッシュの期限に使う）を返す。amr は認可したときの認証の手段で、Org の求める強さと比べる（ADR 0165）。
func (t *Tokens) alive(ctx context.Context, tx port.Tx, realmID, sid, userID, orgID string, amr []string, now time.Time) error {
	_, err := t.aliveUntil(ctx, tx, realmID, sid, userID, orgID, amr, now)
	return err
}

func (t *Tokens) aliveUntil(ctx context.Context, tx port.Tx, realmID, sid, userID, orgID string, amr []string, now time.Time) (time.Time, error) {
	_, next, err := t.lineageUntil(ctx, tx, realmID, sid, userID, orgID, amr, now)
	return next, err
}

// lineage は alive と同じことを確かめ、系列の今のセッションを返す。
func (t *Tokens) lineage(ctx context.Context, tx port.Tx, realmID, sid, userID, orgID string, amr []string, now time.Time) (port.Session, error) {
	s, _, err := t.lineageUntil(ctx, tx, realmID, sid, userID, orgID, amr, now)
	return s, err
}

func (t *Tokens) lineageUntil(ctx context.Context, tx port.Tx, realmID, sid, userID, orgID string, amr []string, now time.Time) (port.Session, time.Time, error) {
	s, next, err := t.Sessions.CheckLineage(ctx, tx, realmID, sid, now)
	if errors.Is(err, session.ErrInvalid) {
		return port.Session{}, time.Time{}, ErrInvalidToken
	}
	if err != nil {
		return port.Session{}, time.Time{}, err
	}
	if s.PrincipalID != userID {
		return port.Session{}, time.Time{}, ErrInvalidToken
	}
	if orgID != "" && orgID != s.ActiveOrgID && t.Orgs != nil {
		// セッションの active な Org と違う Org に向けた認可は、向けた Org の寿命でも切る（ADR 0142）。
		next, err = t.Sessions.OrgLifetime(ctx, tx, s, orgID, now, next)
		if errors.Is(err, session.ErrInvalid) {
			return port.Session{}, time.Time{}, ErrInvalidToken
		}
		if err != nil {
			return port.Session{}, time.Time{}, err
		}
	}
	next, err = t.orgAliveUntil(ctx, tx, realmID, userID, orgID, amr, now, next)
	return s, next, err
}

// orgAliveUntil は認可した Org がまだ使えるかを確かめ、next と Org の次の変わり目の早い方を返す。
func (t *Tokens) orgAliveUntil(ctx context.Context, tx port.Tx, realmID, userID, orgID string, amr []string, now, next time.Time) (time.Time, error) {
	if orgID != "" && t.Orgs != nil {
		at, err := t.Orgs.CheckActive(ctx, tx, realmID, userID, orgID, amr, now)
		if _, ok := errors.AsType[errs.Denial](err); ok || errors.Is(err, errs.PermissionDenied) || errors.Is(err, errs.NotFound) {
			return time.Time{}, ErrInvalidToken
		}
		if err != nil {
			return time.Time{}, err
		}
		if at != nil && at.Before(next) {
			next = *at
		}
	}
	return next, nil
}

// ResourceBound は、認可が自前の API（リソース。RFC 8707）に向けたものかを返す。そのアクセストークンは IAM 自身の
// UserInfo では使えない（aud が IAM ではない。ADR 0112）。
func ResourceBound(g port.Grant) bool { return g.Exchange == "" && len(g.Audiences) > 0 }

// SameResource は、要求の resource（RFC 8707）が認可のリソースと同じ 1 つかを返す。token エンドポイントの resource は、
// 認可要求で指定したものに限る（ここで別のリソースに替えたり、足したりはできない。ADR 0112）。
func SameResource(g port.Grant, resources []string) bool {
	return len(resources) == 1 && ResourceBound(g) && len(g.Audiences) == 1 && g.Audiences[0] == resources[0]
}

// resourceAlive は、自前の API に向けた認可のリソースがまだあり、連携先に許されているかを確かめる。フィーチャーが止まって
// いれば使えない。そうでなければ ErrInvalidToken。リソースに向けていない認可は何もしない。
func (t *Tokens) resourceAlive(ctx context.Context, tx port.Tx, g port.Grant, cl port.Client) error {
	if !ResourceBound(g) {
		return nil
	}
	if !t.ResourceIndicators {
		return ErrInvalidToken
	}
	for _, uri := range g.Audiences {
		_, err := ResourceForClient(ctx, tx, g.RealmID, uri, cl.PublicID)
		if errors.Is(err, ErrInvalidTarget) {
			return ErrInvalidToken
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// Access は検証したアクセストークン。
type Access struct {
	Token  port.OIDCToken
	Grant  port.Grant
	Client port.Client
	// Next は検証の結果が変わりうる次の時刻（トークンの期限、系列・Org の状態の変わり目）。
	Next time.Time
}

// Validate はアクセストークンを検証する。使えないトークンは ErrInvalidToken（理由は返さない）。
func (t *Tokens) Validate(ctx context.Context, tx port.Tx, realmID, token string) (Access, error) {
	now := t.Clock.Now()
	tok, g, err := t.token(ctx, tx, realmID, token, port.TokenAccess)
	if err != nil {
		return Access{}, err
	}
	if !now.Before(tok.ExpiresAt) || revoked(g, now) {
		return Access{}, ErrInvalidToken
	}
	cl, err := tx.Clients().Get(ctx, realmID, g.ClientID)
	if errors.Is(err, errs.NotFound) {
		return Access{}, ErrInvalidToken
	}
	if err != nil {
		return Access{}, err
	}
	next, err := t.grantAliveUntil(ctx, tx, g, now)
	if err != nil {
		return Access{}, err
	}
	for _, at := range []time.Time{tok.ExpiresAt, g.ExpiresAt} {
		if at.Before(next) {
			next = at
		}
	}
	if g.RevokedAt != nil && g.RevokedAt.Before(next) {
		next = *g.RevokedAt
	}
	return Access{Token: tok, Grant: g, Client: cl, Next: next}, nil
}

// UserInfo はアクセストークンの認可で見せてよいユーザーのクレームを返す（OIDC Core 5.3）。認可に acr があれば載せる
// （ID トークンと同じ値。ADR 0093）。
func (t *Tokens) UserInfo(ctx context.Context, tx port.Tx, a Access) (map[string]any, error) {
	claims, err := t.userClaims(ctx, tx, a.Grant)
	if err == nil && t.ACR && a.Grant.ACR != "" {
		claims["acr"] = a.Grant.ACR
	}
	return claims, err
}

// 認可の失効の理由。
const (
	RevokeReasonRefreshReuse = "refresh_reuse"
	RevokeReasonCodeReuse    = "code_reuse"
	RevokeReasonClient       = "client_revoked"
)

// Refreshed はリフレッシュの結果。Reused なら使用済みのリフレッシュトークンが再び使われたので、認可ごと失効させた
// （呼び出し側はトランザクションを確定してから invalid_grant を返す）。
type Refreshed struct {
	Issued
	Reused bool
}

// token は不透明なトークンを、種類と秘密を確かめて返す。使えなければ ErrInvalidToken。
func (t *Tokens) token(ctx context.Context, tx port.Tx, realmID, token, kind string) (port.OIDCToken, port.Grant, error) {
	tid, hash, ok := splitOpaque(token)
	if strings.Count(token, ".") == 2 {
		// JWT のアクセストークン（ADR 0123）。フィーチャーが止まっていれば受けない。
		if !t.JWTAccess || (kind != "" && kind != port.TokenAccess) {
			return port.OIDCToken{}, port.Grant{}, ErrInvalidToken
		}
		tid, hash, ok = splitJWTAccess(token)
	}
	if !ok {
		return port.OIDCToken{}, port.Grant{}, ErrInvalidToken
	}
	tok, err := tx.OIDCTokens().Get(ctx, realmID, tid)
	if errors.Is(err, errs.NotFound) {
		return port.OIDCToken{}, port.Grant{}, ErrInvalidToken
	}
	if err != nil {
		return port.OIDCToken{}, port.Grant{}, err
	}
	if (kind != "" && tok.Kind != kind) || subtle.ConstantTimeCompare(tok.Hash, hash) != 1 {
		return port.OIDCToken{}, port.Grant{}, ErrInvalidToken
	}
	g, err := tx.Grants().Get(ctx, realmID, tok.GrantID)
	if errors.Is(err, errs.NotFound) {
		return port.OIDCToken{}, port.Grant{}, ErrInvalidToken
	}
	return tok, g, err
}

func revoked(g port.Grant, now time.Time) bool {
	return (g.RevokedAt != nil && !now.Before(*g.RevokedAt)) || !now.Before(g.ExpiresAt)
}

// Refresh はリフレッシュトークンを使って新しいトークンを発行する（RFC 6749 6、OAuth 2.0 Security BCP 4.14）。
// リフレッシュトークンは1回限りで、使用済みのものが再び来たら認可（ファミリー）ごと失効させる。ログインの系列の
// 今のセッションの無操作の期限を延ばす（連携先での利用も利用とみなす）。使えないトークンは ErrInvalidGrant。
// b は要求で示した DPoP の鍵・クライアント証明書。結び付けたリフレッシュトークン（公開クライアント）には同じものを求め
// （合わなければ使用済みにせずに ErrInvalidGrant。ADR 0113）、新しいトークンに結び付ける。
// resources は要求の resource（RFC 8707。フィーチャー resource_indicators が動いているときだけ渡す）。認可のリソースと
// 同じ 1 つでなければ、リフレッシュトークンを使わずに ErrInvalidTarget（ADR 0112）。
// rotate が偽（FAPI 2.0 の連携先。ADR 0117）なら、リフレッシュトークンを使用済みにせず、新しいものも出さない（同じトークンを
// 認可の期限まで使え、使い回しの検知はしない）。
func (t *Tokens) Refresh(ctx context.Context, tx port.Tx, cl port.Client, refreshToken string, b Binding, resources []string, rotate bool,
	requestID string) (Refreshed, error) {
	now := t.Clock.Now()
	tok, g, err := t.token(ctx, tx, cl.RealmID, refreshToken, port.TokenRefresh)
	if errors.Is(err, ErrInvalidToken) {
		return Refreshed{}, ErrInvalidGrant
	}
	if err != nil {
		return Refreshed{}, err
	}
	if g.ClientID != cl.ID || revoked(g, now) || !now.Before(tok.ExpiresAt) || !TokenBinding(tok).Satisfies(b) {
		return Refreshed{}, ErrInvalidGrant
	}
	if len(resources) > 0 && !SameResource(g, resources) {
		return Refreshed{}, ErrInvalidTarget
	}
	if !rotate && tok.UsedAt != nil {
		// ローテーションしない連携先（FAPI 2.0）でも、ローテーションで使用済みにしたトークン（設定を変える前のもの）は使えない。
		return Refreshed{}, ErrInvalidGrant
	}
	if rotate {
		fresh, err := tx.OIDCTokens().Use(ctx, cl.RealmID, tok.ID, now)
		if err != nil {
			return Refreshed{}, err
		}
		if !fresh {
			if err := t.revoke(ctx, tx, cl, g, RevokeReasonRefreshReuse, requestID, now); err != nil {
				return Refreshed{}, err
			}
			return Refreshed{Reused: true}, nil
		}
	}
	// Offline の認可（ADR 0126）は系列ではなくユーザー・認証情報で確かめ、セッションの無操作の期限は延ばさない。
	var s port.Session
	if g.Offline {
		_, err = t.offlineAliveUntil(ctx, tx, g, now)
	} else {
		s, err = t.lineage(ctx, tx, g.RealmID, g.SID, g.UserID, g.OrgID, g.AuthMethods, now)
	}
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return Refreshed{}, ErrInvalidGrant
		}
		return Refreshed{}, err
	}
	if err := t.resourceAlive(ctx, tx, g, cl); err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return Refreshed{}, ErrInvalidGrant
		}
		return Refreshed{}, err
	}
	// 連携先を範囲にした停止（ADR 0130。認可の後に始まった停止は、解除されても認可を戻さない）と、連携先の絞り込み（ADR 0149）。
	if _, err := t.clientAllowedUntil(ctx, tx, g, now, now); errors.Is(err, ErrInvalidToken) {
		return Refreshed{}, ErrInvalidGrant
	} else if err != nil {
		return Refreshed{}, err
	}
	if !g.Offline {
		if err := tx.Sessions().Touch(ctx, g.RealmID, s.ID, now); err != nil {
			return Refreshed{}, err
		}
	} else if !rotate {
		// ローテーションしない連携先（FAPI 2.0）は同じリフレッシュトークンを使い続けるので、その無操作の期限を延ばす
		// （認可の期限は超えない）。
		exp, err := t.refreshExpiry(ctx, tx, g, now)
		if err != nil {
			return Refreshed{}, err
		}
		if exp.After(tok.ExpiresAt) {
			if err := tx.OIDCTokens().Extend(ctx, g.RealmID, tok.ID, exp); err != nil {
				return Refreshed{}, err
			}
		}
	}
	out, err := t.issue(ctx, tx, cl, g, "", b, now, rotate)
	return Refreshed{Issued: out}, err
}

// revoke は認可を失効させ、監査ログに残す。
func (t *Tokens) revoke(ctx context.Context, tx port.Tx, cl port.Client, g port.Grant, reason, requestID string, now time.Time) error {
	if err := tx.Grants().Revoke(ctx, g.RealmID, g.ID, now, reason); err != nil {
		return err
	}
	u, err := tx.Users().Get(ctx, g.RealmID, g.UserID)
	if err != nil {
		return err
	}
	typ, result := "oidc.grant_revoked", audit.ResultSuccess
	switch reason {
	case RevokeReasonRefreshReuse:
		typ, result = "oidc.refresh_reused", audit.ResultFailure
	case RevokeReasonCodeReuse:
		typ, result = "oidc.code_reused", audit.ResultFailure
	}
	_, err = eventlog.Record(ctx, tx, t.Clock, audit.Event{
		Type: typ, Result: result, RealmID: g.RealmID, Actor: audit.Actor{Type: "user", ID: u.PublicID}, SessionID: g.SID, SID: g.SID,
		RequestID: requestID, Details: map[string]any{"client_id": cl.PublicID, "reason": reason},
	})
	return err
}

// RevokeReusedCode は、使い回された認可コードから作った認可を失効させる（RFC 6749 4.1.2）。無い・もう失効した認可なら何もしない。
func (t *Tokens) RevokeReusedCode(ctx context.Context, tx port.Tx, cl port.Client, grantID, requestID string) error {
	now := t.Clock.Now()
	g, err := tx.Grants().Get(ctx, cl.RealmID, grantID)
	if errors.Is(err, errs.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if g.ClientID != cl.ID || revoked(g, now) {
		return nil
	}
	return t.revoke(ctx, tx, cl, g, RevokeReasonCodeReuse, requestID, now)
}

// Revoke は連携先が自分のトークンを失効させる（RFC 7009）。アクセストークンでもリフレッシュトークンでも、認可ごと失効させる。
// 知らないトークン・別の連携先のトークンは何もしない（成功として扱う）。
func (t *Tokens) Revoke(ctx context.Context, tx port.Tx, cl port.Client, token, requestID string) error {
	now := t.Clock.Now()
	_, g, err := t.token(ctx, tx, cl.RealmID, token, "")
	if errors.Is(err, ErrInvalidToken) {
		return nil
	}
	if err != nil {
		return err
	}
	if g.ClientID != cl.ID || revoked(g, now) {
		return nil
	}
	return t.revoke(ctx, tx, cl, g, RevokeReasonClient, requestID, now)
}

// Introspection はイントロスペクションの結果（RFC 7662 2.2）。Active が false なら他は空。
type Introspection struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Sub       string `json:"sub,omitempty"`
	// PrincipalType は sub の主体の種類（user か service_account。ADR 0120）。
	PrincipalType port.PrincipalType `json:"principal_type,omitempty"`
	Aud           []string           `json:"aud,omitempty"`
	Iss           string             `json:"iss,omitempty"`
	SID           string             `json:"sid,omitempty"`
	OrgID         string             `json:"org_id,omitempty"`
	AuthTime      int64              `json:"auth_time,omitempty"`
	AMR           []string           `json:"amr,omitempty"`
	// ACR は認可の acr（フィーチャー acr。RFC 9470 6、ADR 0093）。
	ACR string `json:"acr,omitempty"`
	// AAL は amr から求めた認証の強さ（SP 800-63B。0〜3）。フィーチャー acr が動いているときのユーザーのトークンだけ（ADR 0165）。
	AAL *int `json:"aal,omitempty"`
	// Risk はログインの系列の今のセッションのリスクの点数（種類 → 点数。ADR 0084）。毎回セッションから求める。
	Risk map[string]int `json:"risk,omitempty"`
	// Act は Token Exchange で発行したトークンの行為者（RFC 8693 4.1。ADR 0099）。
	Act json.RawMessage `json:"act,omitempty"`
	// Impersonation は運営者のなりすましのトークンか（act.sub が運営者。sid は出さない）。
	Impersonation bool `json:"impersonation,omitempty"`
	// ImpersonationRequest・ImpersonationConsented・ImpersonationEndsAt は、なりすましを許した依頼の ID、本人が承認したか、
	// 代理できる時間の終わり（ADR 0135）。
	ImpersonationRequest   string `json:"impersonation_request,omitempty"`
	ImpersonationConsented *bool  `json:"impersonation_consented,omitempty"`
	ImpersonationEndsAt    int64  `json:"impersonation_ends_at,omitempty"`
	// Cnf はトークンを結び付けた DPoP の鍵（jkt）とクライアント証明書（x5t#S256）（RFC 9449 6.2、RFC 8705 3.2。ADR 0113）。
	Cnf *Confirmation `json:"cnf,omitempty"`
}

// Introspect はトークン（アクセストークンかリフレッシュトークン）が今使えるかを返す（RFC 7662）。
// 使えるかの判定は Validate と同じ（ログインの系列・Org の状態を含む）。結果はキャッシュせず、停止・失効はすぐ反映される。
func (t *Tokens) Introspect(ctx context.Context, tx port.Tx, realmID, token string) (Introspection, error) {
	now := t.Clock.Now()
	tok, g, err := t.token(ctx, tx, realmID, token, "")
	if errors.Is(err, ErrInvalidToken) {
		return Introspection{}, nil
	}
	if err != nil {
		return Introspection{}, err
	}
	if revoked(g, now) || !now.Before(tok.ExpiresAt) || (tok.Kind == port.TokenRefresh && tok.UsedAt != nil) {
		return Introspection{}, nil
	}
	cl, err := tx.Clients().Get(ctx, realmID, g.ClientID)
	if errors.Is(err, errs.NotFound) {
		return Introspection{}, nil
	}
	if err != nil {
		return Introspection{}, err
	}
	if _, err := t.grantAliveUntil(ctx, tx, g, now); err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return Introspection{}, nil
		}
		return Introspection{}, err
	}
	risk, err := t.LineageRisk(ctx, tx, realmID, g.SID)
	if err != nil {
		return Introspection{}, err
	}
	u, err := tx.Users().Get(ctx, realmID, g.UserID)
	if err != nil {
		return Introspection{}, err
	}
	orgPublicID, err := t.orgPublicID(ctx, tx, realmID, g.OrgID)
	if err != nil {
		return Introspection{}, err
	}
	typ := "access_token"
	if tok.Kind == port.TokenRefresh {
		typ = "refresh_token"
	}
	acrValue := ""
	if t.ACR {
		acrValue = g.ACR
	}
	out := Introspection{Active: true, Scope: strings.Join(g.Scopes, " "), ClientID: cl.PublicID, TokenType: typ, Exp: tok.ExpiresAt.Unix(),
		Iat: tok.CreatedAt.Unix(), Sub: u.PublicID, PrincipalType: port.PrincipalUser, Aud: []string{cl.PublicID}, Iss: t.Issuer, SID: g.SID, OrgID: orgPublicID,
		AuthTime: g.AuthTime.Unix(), AMR: g.AuthMethods, ACR: acrValue, Risk: risk, Cnf: confirmation(tok)}
	if t.ACR {
		out.AAL = new(acr.AAL(g.AuthMethods))
	}
	if g.Exchange == "" && len(g.Audiences) > 0 {
		// 自前の API に向けた認可の aud はリソースの URI（RFC 8707、ADR 0112）。
		out.Aud = slices.Clone(g.Audiences)
	}
	return out, exchangeIntrospection(ctx, tx, &out, g)
}

// LineageRisk はログインの系列 sid の今のセッションのリスクの点数（一覧で有効な種類だけ）。今のセッションが無ければ nil。
func (t *Tokens) LineageRisk(ctx context.Context, tx port.Tx, realmID, sid string) (map[string]int, error) {
	s, err := tx.Sessions().GetCurrentBySID(ctx, realmID, sid)
	if errors.Is(err, errs.NotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return session.Risk(ctx, tx, s)
}

// reservedClaims は pre_token のフックが足せないクレーム（IAM が決めるもの）。
var reservedClaims = []string{"iss", "sub", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr", "amr", "azp", "sid", "at_hash",
	"c_hash", "org_id", "email", "email_verified", "attributes", "cnf"}

// pre_token のフックが足すクレームの上限。
const (
	maxHookClaims     = 20
	maxHookClaimBytes = 4096
)

// ErrHookClaims は pre_token のフックの返したクレームが規則に合わないこと（予約されたクレーム、数・大きさの上限）。
var ErrHookClaims = errs.New(errs.KindInternal, "pre_token hook returned invalid claims")

// hookClaims は pre_token のフック（design.md 11.8）を呼び、返したクレームを ID トークンに足す。止められたら ErrInvalidGrant。
func (t *Tokens) hookClaims(ctx context.Context, cl port.Client, g port.Grant, claims map[string]any) error {
	if !t.Hooks.Has(port.HookPreToken) {
		return nil
	}
	in := port.HookInput{Hook: port.HookPreToken, UserID: claims["sub"].(string), AuthMethods: g.AuthMethods, ClientID: cl.PublicID, Scopes: g.Scopes}
	if o, ok := claims["org_id"].(string); ok {
		in.OrgID = o
	}
	res, err := t.Hooks.Run(ctx, in)
	if _, ok := errors.AsType[*hook.DeniedError](err); ok {
		return ErrInvalidGrant
	}
	if err != nil {
		return err
	}
	if len(res.Claims) > maxHookClaims {
		return ErrHookClaims
	}
	if b, err := json.Marshal(res.Claims); err != nil || len(b) > maxHookClaimBytes {
		return ErrHookClaims
	}
	for k, v := range res.Claims {
		if _, taken := claims[k]; k == "" || taken || slices.Contains(reservedClaims, k) {
			return ErrHookClaims
		}
		claims[k] = v
	}
	return nil
}
