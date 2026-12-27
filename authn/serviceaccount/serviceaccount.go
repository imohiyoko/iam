// Package serviceaccount はサービスアカウントとその認証情報を扱う（design.md 11.2、ADR 0074）。
//
// 通知の配信用（ロール system:notification_delivery だけを持つもの）は、フィーチャー service_accounts の
// オン・オフにかかわらず使える（2.4）。それ以外はフィーチャーが動いているときだけ作れ、認証できる。権限は authz のロールの付与で表す。
//
// API キーは "<sac_…>.<256bit 乱数>"、client credentials で発行するアクセストークンは "<sat_…>.<256bit 乱数>"。
// DB には秘密部分の SHA-256 だけを持ち、定数時間で照合する。
package serviceaccount

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// Feature はフィーチャー service_accounts の宣言（features/serviceaccounts が登録する）。
var Feature = feature.Feature{Name: feature.ServiceAccounts, DataVersion: 1}

// IntrospectionFeature はリソースサーバーがイントロスペクション（RFC 7662）で API キーを確かめられるようにする（ADR 0120）。
// 持つデータは無い。
var IntrospectionFeature = feature.Feature{Name: feature.APIKeyIntrospection, DataVersion: 1, Requires: []string{feature.ServiceAccounts}}

// OrgFeature は Org の管理者が公開 API で、その Org のサービスアカウントを扱えるようにする（ADR 0141）。持つデータは無い
// （作ったサービスアカウントは service_accounts のもの）。
var OrgFeature = feature.Feature{Name: feature.OrgServiceAccounts, DataVersion: 1, Requires: []string{feature.Org, feature.ServiceAccounts}}

// PublicTokenFeature はサービスアカウントの client credentials を公開の /oauth2/token でも受ける（ADR 0146）。出すのは登録した
// リソースに向けたトークンだけ。持つデータは無い。
var PublicTokenFeature = feature.Feature{Name: feature.PublicClientCredentials, DataVersion: 1,
	Requires: []string{feature.ServiceAccounts, feature.ResourceIndicators}}

// 認証情報の種類。
const (
	TypeAPIKey         = "api_key"
	TypeClientSecret   = "client_secret"
	TypePrivateKeyJWT  = "private_key_jwt"
	secretLength       = 43 // 32 バイトの base64url
	tokenPrefix        = string(id.SAToken) + "_"
	credentialIDPrefix = string(id.SACredential) + "_"
)

// Created は作ったサービスアカウントと、1回だけ表示する API キー。
type Created struct {
	Account port.ServiceAccount
	APIKey  string
}

// Create はサービスアカウントと API キーを作る（CLI とテスト。監査ログは呼び出し側が残す）。
func Create(ctx context.Context, tx port.Tx, realmID, name string, now time.Time) (Created, error) {
	a := port.ServiceAccount{ID: id.NewExternal(id.ServiceAccount), RealmID: realmID, Name: name, CreatedAt: now}
	if err := tx.ServiceAccounts().Create(ctx, a); err != nil {
		return Created{}, err
	}
	key, err := AddKey(ctx, tx, realmID, a.ID, now)
	return Created{Account: a, APIKey: key}, err
}

// AddKey は API キーを足す（ローテーション用）。
func AddKey(ctx context.Context, tx port.Tx, realmID, accountID string, now time.Time) (string, error) {
	c, key, err := newSecretCredential(realmID, accountID, TypeAPIKey, now, nil)
	if err != nil {
		return "", err
	}
	return key, tx.ServiceAccounts().CreateCredential(ctx, c)
}

// newSecretCredential は秘密を持つ認証情報と、"<ID>.<秘密>" の文字列を作る。
func newSecretCredential(realmID, accountID, typ string, now time.Time, expiresAt *time.Time) (port.ServiceAccountCredential, string, error) {
	secret, h, err := newSecret()
	if err != nil {
		return port.ServiceAccountCredential{}, "", err
	}
	c := port.ServiceAccountCredential{ID: id.NewExternal(id.SACredential), RealmID: realmID, ServiceAccountID: accountID,
		Type: typ, SecretHash: h, CreatedAt: now, ExpiresAt: expiresAt}
	return c, c.ID + "." + secret, nil
}

func newSecret() (string, []byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	secret := base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(secret))
	return secret, h[:], nil
}

// ErrInvalid は認証の失敗。理由は返さない。
var ErrInvalid = errs.WithCode(errs.KindUnauthenticated, errs.CodeAuthenticationFailed, "service account key invalid")

// Authenticator は Bearer のトークン（API キーかアクセストークン）を確かめる。
type Authenticator struct {
	// Enabled はフィーチャー service_accounts が動いているか。動いていなければ配信用だけが認証できる。
	Enabled bool
	// DeliveryOnly は通知の配信用か（ロールの付与で決まる。authn は authz を import しないため、組み立てる側が渡す）。
	DeliveryOnly func(ctx context.Context, tx port.Tx, a port.ServiceAccount) (bool, error)
	// Resource は、サービスアカウント a が resource（RFC 8707）に指定してよい自前の API を返す（使えなければ
	// errs.Invalid の invalid_target）。フィーチャー resource_indicators が動いていなければ nil で、resource は受け付けず、
	// aud を持つトークンも使えない（ADR 0112）。
	Resource func(ctx context.Context, tx port.Tx, realmID, uri string, a port.ServiceAccount) (port.OAuthResource, error)
	// Federation は Workload Identity Federation の結び付け（ADR 0116）。フィーチャー workload_identity が動いていなければ nil で、
	// 結び付けで発行したトークンは使えない。
	Federation Federation
}

// Federation は Workload Identity Federation の結び付けが今も使えるかを確かめる（authn/workloadidentity が実装する）。
type Federation interface {
	// BindingLive は結び付けが残っていて、その発行者が止まっていなければ、結び付けのサービスアカウントの ID と true を返す。
	// error はストレージの障害だけ。
	BindingLive(ctx context.Context, tx port.Tx, realmID, bindingID string) (string, bool, error)
}

// MethodWorkloadIdentity は Workload Identity Federation で発行したアクセストークンの認証の手段（amr。ADR 0116）。
const MethodWorkloadIdentity = "workload_identity"

// federatedPrefix は結び付けで発行したアクセストークンの CredentialID（結び付けの ID）の接頭辞。
const federatedPrefix = string(id.WorkloadIdentityBinding) + "_"

// Authenticated は確かめたサービスアカウントと、その認証の手段・時刻（認可の条件の文脈。ADR 0084）。
type Authenticated struct {
	Account port.ServiceAccount
	// Method は認証情報の種類（amr）：API キーは sak、アクセストークンは発行に使った client_secret か private_key_jwt。
	Method string
	// AuthTime は認証の時刻：API キーは now、アクセストークンは発行の時刻。
	AuthTime time.Time
	// JKT はアクセストークンを結び付けた DPoP の鍵（ADR 0113）。空なら Bearer。呼び出し側が同じ鍵の証明を確かめる。
	JKT string
}

// MethodAPIKey は API キーの認証の手段（amr）。
const MethodAPIKey = "sak"

// IsAccessToken は bearer がアクセストークン（API キーでない）の形かを返す。
func IsAccessToken(bearer string) bool { return strings.HasPrefix(bearer, tokenPrefix) }

// Authenticate は API キーかアクセストークンを確かめ、使えるサービスアカウントを返す。使えないものは ErrInvalid、
// ストレージの障害はそれ以外のエラー（呼び出し側は認証の失敗として扱わない）。
func (au Authenticator) Authenticate(ctx context.Context, tx port.Tx, realmID, bearer string, now time.Time) (Authenticated, error) {
	var out Authenticated
	var accountID string
	if strings.HasPrefix(bearer, tokenPrefix) {
		t, method, err := au.checkToken(ctx, tx, realmID, bearer, now)
		if err != nil {
			return Authenticated{}, err
		}
		if t.Audience != "" {
			// 自前の API に向けたトークン（ADR 0112）は管理 API では使えない。
			return Authenticated{}, ErrInvalid
		}
		accountID, out.Method, out.AuthTime, out.JKT = t.ServiceAccountID, method, t.CreatedAt, t.JKT
	} else {
		c, err := checkSecret(ctx, tx, realmID, bearer, TypeAPIKey, now)
		if err != nil {
			return Authenticated{}, err
		}
		accountID, out.Method, out.AuthTime = c.ServiceAccountID, MethodAPIKey, now
	}
	a, err := tx.ServiceAccounts().Get(ctx, realmID, accountID)
	if err != nil {
		return Authenticated{}, invalidOr(err)
	}
	if err := au.usable(ctx, tx, a, now); err != nil {
		return Authenticated{}, err
	}
	out.Account = a
	return out, nil
}

// CheckAccessToken はアクセストークン（管理 API 向けか自前の API 向け）を確かめ、使えるサービスアカウントとその認証の手段・時刻を返す
// （認可の判定の文脈。ADR 0084）。API キーは受けない。自前の API 向けのトークンは ResourceToken と同じく、リソースと許可が
// 残っているときだけ。使えないものは ErrInvalid。
func (au Authenticator) CheckAccessToken(ctx context.Context, tx port.Tx, realmID, bearer string, now time.Time) (Authenticated, error) {
	if !IsAccessToken(bearer) {
		return Authenticated{}, ErrInvalid
	}
	t, method, err := au.checkToken(ctx, tx, realmID, bearer, now)
	if err != nil {
		return Authenticated{}, err
	}
	a, err := au.tokenAccount(ctx, tx, realmID, t, now)
	if err != nil {
		return Authenticated{}, err
	}
	return Authenticated{Account: a, Method: method, AuthTime: t.CreatedAt, JKT: t.JKT}, nil
}

// ResourceToken は自前の API に向けたアクセストークン（RFC 8707。ADR 0112）を確かめ、トークンと、サービスアカウントと発行に
// 使った認証の手段を返す（イントロスペクション）。管理 API 向けのトークン、使えないサービスアカウント、消えたリソース・許可から
// 外れたサービスアカウント、フィーチャーが止まっているときは ErrInvalid。
func (au Authenticator) ResourceToken(ctx context.Context, tx port.Tx, realmID, bearer string, now time.Time) (port.ServiceAccountToken, Authenticated, error) {
	if au.Resource == nil || !strings.HasPrefix(bearer, tokenPrefix) {
		return port.ServiceAccountToken{}, Authenticated{}, ErrInvalid
	}
	t, method, err := au.checkToken(ctx, tx, realmID, bearer, now)
	if err != nil {
		return port.ServiceAccountToken{}, Authenticated{}, err
	}
	if t.Audience == "" {
		return port.ServiceAccountToken{}, Authenticated{}, ErrInvalid
	}
	a, err := au.tokenAccount(ctx, tx, realmID, t, now)
	if err != nil {
		return port.ServiceAccountToken{}, Authenticated{}, err
	}
	return t, Authenticated{Account: a, Method: method, AuthTime: t.CreatedAt, JKT: t.JKT}, nil
}

// LooksLikeAPIKey は s が API キー（"<sac_…>.<秘密>"）の形かを返す。
func LooksLikeAPIKey(s string) bool { return strings.HasPrefix(s, credentialIDPrefix) }

// APIKey は API キーを確かめ、その認証情報と使えるサービスアカウントを返す（イントロスペクション。ADR 0120）。停止・削除・
// 有効期間・認証情報の無効化・Org の状態は Authenticate と同じく毎回確かめる。使えないものは ErrInvalid。
func (au Authenticator) APIKey(ctx context.Context, tx port.Tx, realmID, key string, now time.Time) (port.ServiceAccountCredential, port.ServiceAccount, error) {
	c, err := checkSecret(ctx, tx, realmID, key, TypeAPIKey, now)
	if err != nil {
		return port.ServiceAccountCredential{}, port.ServiceAccount{}, err
	}
	a, err := tx.ServiceAccounts().Get(ctx, realmID, c.ServiceAccountID)
	if err != nil {
		return port.ServiceAccountCredential{}, port.ServiceAccount{}, invalidOr(err)
	}
	if err := au.usable(ctx, tx, a, now); err != nil {
		return port.ServiceAccountCredential{}, port.ServiceAccount{}, err
	}
	return c, a, nil
}

// tokenAccount は確かめたアクセストークン t のサービスアカウントが今使えるかを確かめて返す。自前の API に向けたトークン
// （Audience あり）は、リソースと許可が残っていて、フィーチャーが動いているときだけ。使えなければ ErrInvalid。
func (au Authenticator) tokenAccount(ctx context.Context, tx port.Tx, realmID string, t port.ServiceAccountToken, now time.Time) (port.ServiceAccount, error) {
	if t.Audience != "" && au.Resource == nil {
		return port.ServiceAccount{}, ErrInvalid
	}
	a, err := tx.ServiceAccounts().Get(ctx, realmID, t.ServiceAccountID)
	if err != nil {
		return port.ServiceAccount{}, invalidOr(err)
	}
	if err := au.usable(ctx, tx, a, now); err != nil {
		return port.ServiceAccount{}, err
	}
	if t.Audience == "" {
		return a, nil
	}
	if _, err := au.Resource(ctx, tx, realmID, t.Audience, a); err != nil {
		if errors.Is(err, errs.Invalid) {
			return port.ServiceAccount{}, ErrInvalid
		}
		return port.ServiceAccount{}, err
	}
	return a, nil
}

// usable はサービスアカウントが now に使えるか（削除・有効期間・停止・Org・フィーチャー）を確かめる。
func (au Authenticator) usable(ctx context.Context, tx port.Tx, a port.ServiceAccount, now time.Time) error {
	if err := Available(ctx, tx, a, now); err != nil {
		var ue *accountstate.UnavailableError
		if errors.As(err, &ue) {
			return ErrInvalid
		}
		return invalidOr(err)
	}
	if !au.Enabled {
		delivery, err := au.DeliveryOnly(ctx, tx, a)
		if err != nil {
			return invalidOr(err)
		}
		if !delivery {
			return ErrInvalid
		}
	}
	return nil
}

// ErrDeleted は削除したサービスアカウント。
var ErrDeleted = errs.WithCode(errs.KindNotFound, "not_found", "service account deleted")

// Available はサービスアカウントが now に使えるかを返す（4.7、4.8）。削除済みは ErrDeleted、有効期間の外か停止中、
// 所属する Org が削除・停止・有効期間の外なら *accountstate.UnavailableError。
func Available(ctx context.Context, tx port.Tx, a port.ServiceAccount, now time.Time) error {
	if a.DeletedAt != nil {
		return ErrDeleted
	}
	if _, err := accountstate.CheckWindow(ctx, tx, a.RealmID, port.SuspensionTargetServiceAccount, a.ID, a.ValidFrom, a.ValidUntil, now, now); err != nil {
		return err
	}
	if a.OrgID == "" {
		return nil
	}
	o, err := tx.Orgs().Get(ctx, a.RealmID, a.OrgID)
	if err != nil {
		return err
	}
	if o.DeletedAt != nil {
		return &accountstate.UnavailableError{Codes: []string{"org_deleted"}}
	}
	_, err = accountstate.CheckWindow(ctx, tx, o.RealmID, port.SuspensionTargetOrg, o.ID, o.ValidFrom, o.ValidUntil, now, now)
	return err
}

// checkSecret は "<sac_…>.<秘密>" を確かめ、種類 typ の使える認証情報を返す。
func checkSecret(ctx context.Context, tx port.Tx, realmID, key, typ string, now time.Time) (port.ServiceAccountCredential, error) {
	cid, secret, ok := strings.Cut(key, ".")
	if !ok || !id.Valid(id.SACredential, cid) || len(secret) != secretLength {
		return port.ServiceAccountCredential{}, ErrInvalid
	}
	c, err := tx.ServiceAccounts().GetCredential(ctx, realmID, cid)
	if err != nil {
		return port.ServiceAccountCredential{}, invalidOr(err)
	}
	h := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(c.SecretHash, h[:]) != 1 || c.Type != typ || !live(c, now) {
		return port.ServiceAccountCredential{}, ErrInvalid
	}
	return c, nil
}

// checkToken はアクセストークンを確かめ、発行に使った認証情報の種類も返す。発行に使った認証情報を無効化すれば、トークンも使えない。
// Workload Identity Federation で発行したもの（ADR 0116）は、結び付けと発行者が今も使えることを確かめる。
func (au Authenticator) checkToken(ctx context.Context, tx port.Tx, realmID, token string, now time.Time) (port.ServiceAccountToken, string, error) {
	tid, secret, ok := strings.Cut(token, ".")
	if !ok || !id.Valid(id.SAToken, tid) || len(secret) != secretLength {
		return port.ServiceAccountToken{}, "", ErrInvalid
	}
	t, err := tx.ServiceAccounts().GetToken(ctx, realmID, tid)
	if err != nil {
		return port.ServiceAccountToken{}, "", invalidOr(err)
	}
	h := sha256.Sum256([]byte(secret))
	if subtle.ConstantTimeCompare(t.Hash, h[:]) != 1 || !now.Before(t.ExpiresAt) {
		return port.ServiceAccountToken{}, "", ErrInvalid
	}
	if strings.HasPrefix(t.CredentialID, federatedPrefix) {
		if au.Federation == nil {
			return port.ServiceAccountToken{}, "", ErrInvalid
		}
		accountID, ok, err := au.Federation.BindingLive(ctx, tx, realmID, t.CredentialID)
		if err != nil {
			return port.ServiceAccountToken{}, "", errs.Wrap(errs.KindUnavailable, err, "service account: authenticate")
		}
		if !ok || accountID != t.ServiceAccountID {
			return port.ServiceAccountToken{}, "", ErrInvalid
		}
		return t, MethodWorkloadIdentity, nil
	}
	c, err := tx.ServiceAccounts().GetCredential(ctx, realmID, t.CredentialID)
	if err != nil {
		return port.ServiceAccountToken{}, "", invalidOr(err)
	}
	if !live(c, now) {
		return port.ServiceAccountToken{}, "", ErrInvalid
	}
	return t, c.Type, nil
}

// live は認証情報が無効化されておらず、期限の内か。
func live(c port.ServiceAccountCredential, now time.Time) bool {
	return c.RevokedAt == nil && (c.ExpiresAt == nil || now.Before(*c.ExpiresAt))
}

// invalidOr は見つからなければ ErrInvalid、それ以外はストレージの障害として返す。
func invalidOr(err error) error {
	if errors.Is(err, errs.NotFound) {
		return ErrInvalid
	}
	return errs.Wrap(errs.KindUnavailable, err, "service account: authenticate")
}
