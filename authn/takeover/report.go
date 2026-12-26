package takeover

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/ratelimit"
)

// 「自分ではない」の報告と、端末の締め出し（ADR 0133）。
//
// セキュリティ上重要なコード（13.2）。不変条件：
//   - 締め出しはアカウントと端末の組み合わせだけ。同じブラウザでほかのアカウントに入るのは止めない
//   - 報告・締め出しの解除は、先にいた方を守る（CanEnd）。乗っ取った人が後から足した認証手段では、本人の系列を切れず、
//     自分の端末の締め出しも解けない
//   - 報告したセッション自身の端末は締め出さない（本人が自分を締め出さない）
//   - メールによる解除の宛先は、報告した系列が始まった時点で確認済みだったメールだけ。トークンは1回限りで期限が短い。
//     IAM にはトークンのハッシュだけを置き、ログ・監査ログ・エラーに出さない
//   - 解除の依頼（RequestRelease）は、アカウント・締め出しの有無で応答を変えない（4.9）

// 監査ログと通知。
const (
	EventReported     = "session.reported"
	EventDeviceBlock  = "device.blocked"
	EventDeviceUnlock = "device.unblocked"
	// ReasonReported は報告で系列を失効させた理由。
	ReasonReported = "reported_by_user"
	// TypeTakeoverReported は本人への通知（ID だけ。ADR 0031）：本人の系列が「自分ではない」と報告されて切られた。
	TypeTakeoverReported = "takeover_reported"
	// TypeDeviceBlockRelease は締め出した端末の解除のリンク（報告した系列が始まった時点で確認済みだったメールへ）。
	TypeDeviceBlockRelease = "device_block_release"
)

// CodeDeviceBlocked は締め出した端末からのログインの拒否の理由（本人確認の後。4.9）。
const CodeDeviceBlocked = "device_blocked"

// DefaultBlockTTL は締め出しの期間の既定、DefaultReleaseTTL は解除のリンクの有効期間の既定。
const (
	DefaultBlockTTL   = 90 * 24 * time.Hour
	DefaultReleaseTTL = 30 * time.Minute
)

// ErrInvalidToken は、無い・期限切れ・使用済み・別の realm の解除のトークン。区別しない。
var ErrInvalidToken = errs.WithCode(errs.KindInvalid, "invalid_token", "device block release link is invalid or expired")

// Blocked は締め出した端末からのログインの拒否（errs.Denial）。
type Blocked struct{}

func (Blocked) Error() string { return "device is blocked for this account" }

// Reasons は拒否の理由のコード。
func (Blocked) Reasons() []string { return []string{CodeDeviceBlocked} }

// Lookup は端末の Cookie の値をブラインドインデックスにする（端末の記録と同じ値。authn/device）。
type Lookup func(ctx context.Context, token string) ([]byte, error)

// Service は報告・締め出し・解除を行う。
type Service struct {
	Storage  port.Storage
	Cache    port.EphemeralStore
	Clock    clock.Clock
	Sessions *session.Manager
	Accounts *account.Service
	Notify   *notify.Service
	// Lookup は端末の Cookie のブラインドインデックス。
	Lookup Lookup
	// BlockTTL は締め出しの期間（零値なら DefaultBlockTTL）、ReleaseTTL は解除のリンクの有効期間（零値なら DefaultReleaseTTL）。
	BlockTTL   time.Duration
	ReleaseTTL time.Duration
	// PerUser はユーザーごとの解除のリンクの発行の回数の上限。nil なら制限しない。
	PerUser *ratelimit.Limiter
	Log     *slog.Logger
}

func (s *Service) blockTTL() time.Duration {
	if s.BlockTTL <= 0 {
		return DefaultBlockTTL
	}
	return s.BlockTTL
}

func (s *Service) releaseTTL() time.Duration {
	if s.ReleaseTTL <= 0 {
		return DefaultReleaseTTL
	}
	return s.ReleaseTTL
}

func (s *Service) logger() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

// Client は監査ログに残す接続元。
type Client struct{ IP, UserAgent, RequestID string }

// Reported は報告の結果。
type Reported struct {
	// Revoked は失効させたセッションの ID（呼び出し側がコミットの後に Sessions.ForgetIDs に渡す）。
	Revoked []string
	// Block は作った締め出し（締め出さなかったら nil）。
	Block *port.DeviceBlock
	// Since は報告した系列が始まった時刻（見直しの起点）。
	Since time.Time
}

// Report は caller のセッションから、本人の target の系列を「自分ではない」と報告する。呼び出し側のトランザクションで呼ぶ。
// CanEnd を確かめ（直近の認証は呼び出し側）、系列を失効させ、block なら target の端末をこのアカウントで締め出し、本人に知らせる。
// target が caller と同じ系列なら errs.Invalid（自分を報告しない）。
func (s *Service) Report(ctx context.Context, tx port.Tx, caller, target port.Session, block bool, actor audit.Actor, c Client) (Reported, error) {
	if (caller.SID != "" && caller.SID == target.SID) || caller.ID == target.ID {
		return Reported{}, errs.New(errs.KindInvalid, "cannot report own session")
	}
	if err := CanEnd(ctx, tx, caller, target); err != nil {
		return Reported{}, err
	}
	realmID := target.RealmID
	ids, err := s.Sessions.RevokeLineageTx(ctx, tx, realmID, target.ID, ReasonReported, actor, c.RequestID)
	if err != nil {
		return Reported{}, err
	}
	out := Reported{Revoked: ids, Since: session.LineageStart(target)}
	// 報告したセッションと同じ端末は締め出さない（本人が今の端末から自分を締め出さない）。
	if block && target.DeviceID != "" && target.DeviceID != caller.DeviceID {
		b, err := s.block(ctx, tx, target, actor, c)
		if err != nil {
			return Reported{}, err
		}
		out.Block = b
	}
	details := map[string]any{"sid": target.SID, "revoked": len(ids), "blocked": out.Block != nil}
	if target.DeviceID != "" {
		details["device_id"] = target.DeviceID
	}
	if _, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventReported, Result: audit.ResultSuccess, RealmID: realmID, Actor: actor,
		SessionID: caller.ID, IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID, Details: details}); err != nil {
		return Reported{}, err
	}
	u, err := tx.Users().Get(ctx, realmID, target.PrincipalID)
	if err != nil {
		return Reported{}, err
	}
	n := port.Notification{Type: TypeTakeoverReported, RealmID: realmID, UserID: u.PublicID, DeviceID: target.DeviceID}
	if err := s.notifyAll(ctx, tx, u.ID, n); err != nil {
		return Reported{}, err
	}
	return out, nil
}

// block は target の端末を、target の本人のアカウントで締め出す。端末の記録が無ければ（忘れた後）締め出さない。
// 既に締め出していれば、期限と報告した系列を新しくする。
func (s *Service) block(ctx context.Context, tx port.Tx, target port.Session, actor audit.Actor, c Client) (*port.DeviceBlock, error) {
	realmID, userID := target.RealmID, target.PrincipalID
	ds, err := tx.KnownDevices().ListByUser(ctx, realmID, userID)
	if err != nil {
		return nil, err
	}
	var lookup []byte
	for _, d := range ds {
		if d.PublicID == target.DeviceID {
			lookup = d.Lookup
		}
	}
	if lookup == nil {
		return nil, nil
	}
	now := s.Clock.Now()
	b := port.DeviceBlock{ID: id.New(id.DeviceBlock), PublicID: id.NewExternal(id.DeviceBlock), RealmID: realmID, UserID: userID,
		Lookup: bytes.Clone(lookup), DeviceID: target.DeviceID, ReportedSID: target.SID, TargetStartedAt: session.LineageStart(target),
		CreatedAt: now, ExpiresAt: now.Add(s.blockTTL())}
	old, err := tx.DeviceBlocks().Find(ctx, realmID, userID, lookup)
	switch {
	case err == nil:
		// 前の締め出しより早く始まった系列なら、解除のときに求める時点はその早い方にする（緩めない）。
		if old.TargetStartedAt.Before(b.TargetStartedAt) {
			b.TargetStartedAt = old.TargetStartedAt
		}
		b.PublicID = old.PublicID
		if err := tx.DeviceBlocks().Delete(ctx, realmID, old.ID); err != nil {
			return nil, err
		}
	case !errors.Is(err, errs.NotFound):
		return nil, err
	}
	if err := tx.DeviceBlocks().Create(ctx, b); err != nil {
		return nil, err
	}
	if _, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventDeviceBlock, Result: audit.ResultSuccess, RealmID: realmID, Actor: actor,
		IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID,
		Details: map[string]any{"block_id": b.PublicID, "device_id": b.DeviceID, "sid": b.ReportedSID, "expires_at": b.ExpiresAt}}); err != nil {
		return nil, err
	}
	return &b, nil
}

// Check は、端末の Cookie token のブラウザがユーザーのアカウントで締め出されていれば Blocked を返す。セッションの発行
// （端末の記録の前）に、呼び出し側のトランザクションで呼ぶ。Cookie が無い・形が違えば締め出していない（新しい端末になる）。
func (s *Service) Check(ctx context.Context, tx port.Tx, realmID, userID, token string) error {
	if token == "" || s.Lookup == nil {
		return nil
	}
	lk, err := s.Lookup(ctx, token)
	if err != nil || lk == nil {
		return err
	}
	b, err := tx.DeviceBlocks().Find(ctx, realmID, userID, lk)
	if errors.Is(err, errs.NotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !s.Clock.Now().Before(b.ExpiresAt) {
		return nil
	}
	return Blocked{}
}

// Active はユーザーの、期限の切れていない締め出しを返す。
func (s *Service) Active(ctx context.Context, tx port.Tx, realmID, userID string) ([]port.DeviceBlock, error) {
	bs, err := tx.DeviceBlocks().ListByUser(ctx, realmID, userID)
	if err != nil {
		return nil, err
	}
	now := s.Clock.Now()
	out := make([]port.DeviceBlock, 0, len(bs))
	for _, b := range bs {
		if now.Before(b.ExpiresAt) {
			out = append(out, b)
		}
	}
	return out, nil
}

// Unblock は caller のセッションから、本人の締め出し publicID を解く。caller が、締め出したときに報告した系列が始まった
// 時点で持っていた認証手段でログインしていることを求める（無ければ ErrOlderCredentialRequired。直近の認証は呼び出し側）。
// 無い・期限切れ・他人のものなら errs.NotFound。
func (s *Service) Unblock(ctx context.Context, tx port.Tx, caller port.Session, publicID string, actor audit.Actor, c Client) error {
	b, err := tx.DeviceBlocks().GetByPublicID(ctx, caller.RealmID, publicID)
	if err != nil {
		return err
	}
	if b.UserID != caller.PrincipalID || !s.Clock.Now().Before(b.ExpiresAt) {
		return errs.NotFound
	}
	if session.LineageStart(caller).After(b.TargetStartedAt) {
		ok, err := CredentialsPredate(ctx, tx, caller, b.TargetStartedAt)
		if err != nil {
			return err
		}
		if !ok {
			return ErrOlderCredentialRequired
		}
	}
	return s.remove(ctx, tx, b, actor, "user", c)
}

// RemoveByOperator は運営者が締め出しを解く。無ければ errs.NotFound。
func (s *Service) RemoveByOperator(ctx context.Context, tx port.Tx, realmID, userID, publicID string, actor audit.Actor, c Client) error {
	b, err := tx.DeviceBlocks().GetByPublicID(ctx, realmID, publicID)
	if err != nil {
		return err
	}
	if b.UserID != userID {
		return errs.NotFound
	}
	return s.remove(ctx, tx, b, actor, "operator", c)
}

func (s *Service) remove(ctx context.Context, tx port.Tx, b port.DeviceBlock, actor audit.Actor, by string, c Client) error {
	if err := tx.DeviceBlocks().Delete(ctx, b.RealmID, b.ID); err != nil {
		return err
	}
	_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventDeviceUnlock, Result: audit.ResultSuccess, RealmID: b.RealmID, Actor: actor,
		IP: c.IP, UserAgent: c.UserAgent, RequestID: c.RequestID, Details: map[string]any{"block_id": b.PublicID, "device_id": b.DeviceID, "by": by}})
	return err
}

// ---------------------------------------------------------------------------
// 締め出された端末からの、メールによる解除

type ticket struct {
	UserID  string `json:"u"` // 内部 ID
	BlockID string `json:"b"` // 公開 ID
}

func releaseKey(realmID, token string) string {
	h := sha256.Sum256([]byte(token))
	return "deviceblock:v1:" + realmID + ":" + hex.EncodeToString(h[:])
}

// RequestRelease は、締め出された端末（Cookie token）から、メールアドレス email のアカウントの締め出しの解除を頼む。
// 締め出しがあれば、報告した系列が始まった時点で確認済みだったメールに 1 回限りのリンクを送る。アカウント・締め出しの有無や、
// 回数の上限で応答を変えない（エラーは基盤の障害だけ）。
func (s *Service) RequestRelease(ctx context.Context, realmID, email, token string) error {
	if token == "" || s.Lookup == nil {
		return nil
	}
	lk, err := s.Lookup(ctx, token)
	if err != nil || lk == nil {
		return err
	}
	err = s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		e, err := s.Accounts.FindByEmail(ctx, tx, realmID, email)
		if err != nil || e.VerifiedAt == nil {
			return err
		}
		u, err := tx.Users().Get(ctx, realmID, e.UserID)
		if err != nil || u.Status != port.UserActive {
			return err
		}
		b, err := tx.DeviceBlocks().Find(ctx, realmID, u.ID, lk)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		if !now.Before(b.ExpiresAt) {
			return nil
		}
		if s.Accounts.IndexOnly {
			s.logger().WarnContext(ctx, "device block release link not sent: addresses are not stored (index_only)")
			return nil
		}
		if s.PerUser != nil {
			if err := s.PerUser.Allow(ctx, realmID+":"+u.ID); err != nil {
				return err
			}
		}
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return err
		}
		tok := base64.RawURLEncoding.EncodeToString(raw)
		t, err := json.Marshal(ticket{UserID: u.ID, BlockID: b.PublicID})
		if err != nil {
			return err
		}
		// トランザクションが取り消されても、通知の無い（使われない）トークンが期限まで残るだけ。
		if err := s.Cache.Set(ctx, releaseKey(realmID, tok), t, s.releaseTTL()); err != nil {
			return err
		}
		n := port.Notification{Type: TypeDeviceBlockRelease, RealmID: realmID, UserID: u.PublicID, DeviceID: b.DeviceID}
		return s.notifyBefore(ctx, tx, u.ID, n, b.TargetStartedAt, tok, now.Add(s.releaseTTL()))
	})
	if err == nil || errors.Is(err, errs.NotFound) || errors.As(err, new(*ratelimit.ExceededError)) {
		return nil
	}
	return err
}

// CompleteRelease はリンクのトークンで締め出しを解く。無い・期限切れ・使用済みなら ErrInvalidToken。
func (s *Service) CompleteRelease(ctx context.Context, realmID, token string, c Client) error {
	if token == "" || len(token) > 128 {
		return ErrInvalidToken
	}
	raw, ok, err := s.Cache.Take(ctx, releaseKey(realmID, token))
	if err != nil {
		return err
	}
	if !ok {
		return ErrInvalidToken
	}
	var t ticket
	if err := json.Unmarshal(raw, &t); err != nil {
		return ErrInvalidToken
	}
	err = s.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		u, err := tx.Users().Get(ctx, realmID, t.UserID)
		if err != nil {
			return err
		}
		b, err := tx.DeviceBlocks().GetByPublicID(ctx, realmID, t.BlockID)
		if err != nil {
			return err
		}
		if b.UserID != u.ID {
			return errs.NotFound
		}
		return s.remove(ctx, tx, b, audit.Actor{Type: "user", ID: u.PublicID}, "email", c)
	})
	if errors.Is(err, errs.NotFound) {
		return ErrInvalidToken
	}
	return err
}

// notifyAll は本人の確認済みの全メールに n を送る（宛先は claim で取り出させる）。アドレスを保存しない構成のメールがあれば、
// 宛先なしの通知を 1 件出し、外部が user_id から宛先を解決する（new_device_login と同じ形）。
func (s *Service) notifyAll(ctx context.Context, tx port.Tx, userID string, n port.Notification) error {
	if s.Notify == nil {
		return nil
	}
	es, err := tx.Emails().ListByUser(ctx, n.RealmID, userID)
	if err != nil {
		return err
	}
	unresolved, sent := false, false
	for _, e := range es {
		if e.VerifiedAt == nil {
			continue
		}
		if s.Accounts == nil || s.Accounts.IndexOnly || len(e.Ciphertext) == 0 {
			unresolved = true
			continue
		}
		addr, err := s.Accounts.EmailAddress(ctx, tx, e)
		if err != nil {
			return err
		}
		if _, err := s.Notify.Enqueue(ctx, tx, n, &notify.Secret{To: addr, ExpiresAt: s.Clock.Now().Add(24 * time.Hour)}); err != nil {
			return err
		}
		sent = true
	}
	if unresolved || !sent {
		_, err := s.Notify.Enqueue(ctx, tx, n, nil)
		return err
	}
	return nil
}

// notifyBefore は、cutoff の時点（同じ時刻を含む）で確認済みだったメールにだけ、トークン付きの n を送る。
func (s *Service) notifyBefore(ctx context.Context, tx port.Tx, userID string, n port.Notification, cutoff time.Time, token string, exp time.Time) error {
	es, err := tx.Emails().ListByUser(ctx, n.RealmID, userID)
	if err != nil {
		return err
	}
	for _, e := range es {
		if e.VerifiedAt == nil || e.VerifiedAt.After(cutoff) || len(e.Ciphertext) == 0 {
			continue
		}
		addr, err := s.Accounts.EmailAddress(ctx, tx, e)
		if err != nil {
			return err
		}
		if _, err := s.Notify.Enqueue(ctx, tx, n, &notify.Secret{To: addr, Token: token, ExpiresAt: exp}); err != nil {
			return err
		}
	}
	return nil
}
