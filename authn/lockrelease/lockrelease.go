// Package lockrelease は本人によるロック（停止）の解除を扱う（ADR 0130）。
//
// 停止に本人が解除できるきっかけ（SelfRelease。passkey の登録、規約への同意、本人からの依頼など）を付けておく。
// きっかけが起きると、解除のトークンを発行し、停止より前に確認済みだったメールへ解除のリンクを送る（通知。文面と URL は
// 外部が作る。ADR 0031）。本人がリンクを踏むと、そのきっかけで解除できる停止を解除する。
//
// セキュリティ上重要なコード（13.2）。不変条件：
//   - 宛先は、停止の開始より前に確認済みだったメールだけ。乗っ取った人が後から足したメールや認証方式では解除できない
//   - トークンは1回限りで期限が短い。IAM にはトークンのハッシュだけを置き、ログ・監査ログ・エラーに出さない
//   - 解除は、リンクを踏んだ時点でまだ有効で、同じきっかけを持つ停止だけ（発行の後に運営者が付け替えた停止は解除しない）
//   - 本人からの依頼（TriggerRequest）は、アカウントの有無や状態で応答を変えない（4.9）
//   - アドレスを保存しない構成（index_only。9.6）では、宛先を IAM で確かめられないので送らない
package lockrelease

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/ratelimit"
)

// IAM が自分で起こすきっかけ。これ以外（規約への同意など）は、連携先が管理 API で知らせる。
const (
	// TriggerRequest は本人からの解除の依頼（ログインなしでメールアドレスから頼む）。
	TriggerRequest = "request"
	// TriggerPasskeyRegistered は passkey の登録。
	TriggerPasskeyRegistered = "passkey_registered"
	// TriggerPasswordChanged はパスワードを前と違うものに変えたこと（ADR 0164）。パスワードだけでログインしたセッションでの変更は
	// 含まない（漏れたパスワードでも変えられるので、きっかけにしない）。
	TriggerPasswordChanged = "password_changed"
)

// DefaultTTL はリンクの有効期間の既定。
const DefaultTTL = 30 * time.Minute

// ErrInvalidToken は、無い・期限切れ・使用済み・別の realm のトークン。区別しない。
var ErrInvalidToken = errs.WithCode(errs.KindInvalid, "invalid_token", "lock release link is invalid or expired")

// Service は解除のリンクを送り、リンクで解除する。
type Service struct {
	Storage  port.Storage
	Cache    port.EphemeralStore
	Clock    clock.Clock
	Accounts *account.Service
	Notify   *notify.Service
	// TTL はリンクの有効期間。零値なら DefaultTTL。
	TTL time.Duration
	// PerUser はユーザーごとのリンクの発行の回数の上限（通知の送りつけを防ぐ）。nil なら制限しない。
	PerUser *ratelimit.Limiter
	Log     *slog.Logger
}

type ticket struct {
	UserID      string   `json:"u"` // 内部 ID
	Trigger     string   `json:"t"`
	Suspensions []string `json:"s"` // 公開 ID
}

func key(realmID, token string) string {
	h := sha256.Sum256([]byte(token))
	return "lockrelease:v1:" + realmID + ":" + hex.EncodeToString(h[:])
}

func (s *Service) ttl() time.Duration {
	if s.TTL <= 0 {
		return DefaultTTL
	}
	return s.TTL
}

func (s *Service) logger() *slog.Logger {
	if s.Log == nil {
		return slog.Default()
	}
	return s.Log
}

// Releasable は、now に有効で、trigger で本人が解除できるユーザーの停止を返す。
func Releasable(ctx context.Context, tx port.Tx, realmID, userID, trigger string, now time.Time) ([]port.Suspension, error) {
	ss, err := tx.Suspensions().ListByTarget(ctx, realmID, port.SuspensionTargetUser, userID)
	if err != nil {
		return nil, err
	}
	var out []port.Suspension
	for _, sp := range ss {
		if active(sp, now) && sp.Effect == "" && slices.Contains(sp.SelfRelease, trigger) {
			out = append(out, sp)
		}
	}
	return out, nil
}

func active(sp port.Suspension, now time.Time) bool {
	return sp.LiftedAt == nil && !sp.StartsAt.After(now) && (sp.EndsAt == nil || sp.EndsAt.After(now))
}

// Trigger はきっかけが起きたことを受け取る（呼び出し側のトランザクションで）。そのきっかけで解除できる停止があれば、
// 解除のリンクを送る。送ったか（宛先があったか）を返す。解除できる停止が無いのは失敗ではない。
func (s *Service) Trigger(ctx context.Context, tx port.Tx, realmID string, u port.User, trigger string) (bool, error) {
	if u.Status != port.UserActive {
		return false, nil
	}
	now := s.Clock.Now()
	ss, err := Releasable(ctx, tx, realmID, u.ID, trigger, now)
	if err != nil || len(ss) == 0 {
		return false, err
	}
	if s.Accounts.IndexOnly {
		s.logger().WarnContext(ctx, "lock release link not sent: addresses are not stored (index_only)")
		return false, nil
	}
	// 宛先は、どの停止よりも前に確認済みだったメール。
	cutoff := ss[0].StartsAt
	for _, sp := range ss[1:] {
		if sp.StartsAt.Before(cutoff) {
			cutoff = sp.StartsAt
		}
	}
	es, err := tx.Emails().ListByUser(ctx, realmID, u.ID)
	if err != nil {
		return false, err
	}
	var to []string
	for _, e := range es {
		if e.VerifiedAt == nil || !e.VerifiedAt.Before(cutoff) || len(e.Ciphertext) == 0 {
			continue
		}
		addr, err := s.Accounts.EmailAddress(ctx, tx, e)
		if err != nil {
			return false, err
		}
		to = append(to, addr)
	}
	if len(to) == 0 {
		return false, nil
	}
	if s.PerUser != nil {
		if err := s.PerUser.Allow(ctx, realmID+":"+u.ID); err != nil {
			return false, err
		}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	token := base64.RawURLEncoding.EncodeToString(b)
	t := ticket{UserID: u.ID, Trigger: trigger}
	for _, sp := range ss {
		t.Suspensions = append(t.Suspensions, sp.PublicID)
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return false, err
	}
	// トランザクションが取り消されても、通知の無い（使われない）トークンが期限まで残るだけ。
	if err := s.Cache.Set(ctx, key(realmID, token), raw, s.ttl()); err != nil {
		return false, err
	}
	exp := now.Add(s.ttl())
	for _, addr := range to {
		n := port.Notification{Type: notify.TypeLockRelease, RealmID: realmID, UserID: u.PublicID, Category: ss[0].Category}
		if _, err := s.Notify.Enqueue(ctx, tx, n, &notify.Secret{To: addr, Token: token, ExpiresAt: exp}); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Request は本人からの解除の依頼（TriggerRequest）。アドレスが無い・確認していない・解除できる停止が無い・回数の上限の
// どれでも、同じく nil を返す（4.9）。返すのはストレージの障害だけ。
func (s *Service) Request(ctx context.Context, realmID, email string) error {
	err := s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		e, err := s.Accounts.FindByEmail(ctx, tx, realmID, email)
		if err != nil {
			return err
		}
		if e.VerifiedAt == nil {
			return nil
		}
		u, err := tx.Users().Get(ctx, realmID, e.UserID)
		if err != nil {
			return err
		}
		_, err = s.Trigger(ctx, tx, realmID, u, TriggerRequest)
		return err
	})
	if err == nil || errors.Is(err, errs.NotFound) || errors.As(err, new(*ratelimit.ExceededError)) {
		return nil
	}
	return err
}

// Complete はリンクのトークンで停止を解除し、解除した停止と対象のユーザーを返す。トークンは成否によらず使い切る。
// 呼び出し側は確定の後に、セッションの検証結果と認可のキャッシュを消す。
func (s *Service) Complete(ctx context.Context, realmID, token, requestID string) (port.User, []port.Suspension, error) {
	if token == "" || len(token) > 128 {
		return port.User{}, nil, ErrInvalidToken
	}
	raw, ok, err := s.Cache.Take(ctx, key(realmID, token))
	if err != nil {
		return port.User{}, nil, err
	}
	if !ok {
		return port.User{}, nil, ErrInvalidToken
	}
	var t ticket
	if err := json.Unmarshal(raw, &t); err != nil {
		return port.User{}, nil, ErrInvalidToken
	}
	var u port.User
	var lifted []port.Suspension
	err = s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		lifted = nil
		var err error
		if u, err = tx.Users().Get(ctx, realmID, t.UserID); err != nil {
			return err
		}
		now := s.Clock.Now()
		actor := audit.Actor{Type: "user", ID: u.PublicID}
		for _, pid := range t.Suspensions {
			sp, err := tx.Suspensions().GetByPublicID(ctx, realmID, pid)
			if errors.Is(err, errs.NotFound) {
				continue
			}
			if err != nil {
				return err
			}
			// 発行の後に解除・終了したもの、別の対象のもの、きっかけを外したものは解除しない。
			if sp.TargetType != port.SuspensionTargetUser || sp.TargetID != u.ID || !active(sp, now) || !slices.Contains(sp.SelfRelease, t.Trigger) {
				continue
			}
			x, err := s.Accounts.LiftSuspension(ctx, tx, realmID, sp, "self_release:"+t.Trigger, actor, requestID)
			if err != nil {
				return err
			}
			lifted = append(lifted, x)
		}
		return nil
	})
	if errors.Is(err, errs.NotFound) {
		return port.User{}, nil, ErrInvalidToken
	}
	if err != nil {
		return port.User{}, nil, err
	}
	return u, lifted, nil
}
