package provider

import (
	"context"
	"errors"
	"slices"
	"time"
	"unicode/utf8"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// なりすまし（代理ログイン）の依頼（ADR 0135）。なりすましは承認済みで期限内の依頼があるときだけ許す。依頼が承認済みになるのは、
// 承認の経路が user で本人が承認したときか、operators で依頼者・本人以外の運営者の承認の数が必須数以上になったときだけ。
// 権限（users:impersonate・users:approve_impersonation）と outranks・step-up は server が確かめる。

// 依頼の状態（時刻の列から決める）。
const (
	RequestPending  = "pending"
	RequestApproved = "approved"
	RequestDenied   = "denied"
	RequestRevoked  = "revoked"
	// RequestExpired は承認されないまま承認待ちの期限を過ぎた依頼。
	RequestExpired = "expired"
	// RequestEnded は承認済みで、代理できる時間が終わった依頼。
	RequestEnded = "ended"
)

// EventImpersonationDisclosed は、本人への通知を保留した依頼の保留の終わり（予約した出来事）。
const EventImpersonationDisclosed = "impersonation.disclosed"

// 依頼の上限。
const (
	// MinImpersonationWindow は代理できる時間の下限。
	MinImpersonationWindow = time.Minute
	// MaxImpersonationReason・MaxImpersonationReference は理由と根拠の参照の長さ（文字数）。
	MaxImpersonationReason    = 1000
	MaxImpersonationReference = 200
	// MaxImpersonationApprovers は運営者の承認の必須数の上限。
	MaxImpersonationApprovers = 3
)

// 既定値（設定を省いたとき）。
const (
	DefaultImpersonationPendingTTL    = 24 * time.Hour
	DefaultImpersonationWindow        = 30 * time.Minute
	DefaultImpersonationWindowMax     = 2 * time.Hour
	DefaultImpersonationNotifyHoldMax = 90 * 24 * time.Hour
)

var (
	// ErrImpersonationClient は、依頼の連携先がなりすましを許していない。
	ErrImpersonationClient = errs.WithCode(errs.KindInvalid, "invalid_client", "the client does not allow impersonation")
	// ErrImpersonationApproval は知らない承認の経路。
	ErrImpersonationApproval = errs.WithCode(errs.KindInvalid, "invalid_approval", "approval must be user or operators")
	// ErrUnconsentedDisabled は、本人の許諾なしの経路（operators）を設定で許していない。
	ErrUnconsentedDisabled = errs.WithCode(errs.KindInvalid, "unconsented_disabled", "approval by operators is not enabled")
	// ErrImpersonationWindow は代理できる時間が範囲の外。
	ErrImpersonationWindow = errs.WithCode(errs.KindInvalid, "invalid_window", "window is out of range")
	// ErrImpersonationReason は理由が空か長すぎる（根拠の参照が長すぎるときも）。
	ErrImpersonationReason = errs.WithCode(errs.KindInvalid, "invalid_reason", "reason is empty or too long")
	// ErrNotifyHold は通知の保留が許されない・範囲の外。
	ErrNotifyHold = errs.WithCode(errs.KindInvalid, "invalid_notify_hold", "notify hold is not allowed or out of range")
	// ErrImpersonationRequestExists は同じ依頼者・本人・連携先の、終わっていない依頼がある。
	ErrImpersonationRequestExists = errs.WithCode(errs.KindConflict, "request_exists", "an active impersonation request exists")
	// ErrImpersonationNotPending は承認待ちでない依頼の承認・拒否。
	ErrImpersonationNotPending = errs.WithCode(errs.KindConflict, "request_not_pending", "the impersonation request is not pending")
	// ErrImpersonationNotActive は終わった依頼（拒否・期限切れ・時間切れ）の取り消し。
	ErrImpersonationNotActive = errs.WithCode(errs.KindConflict, "request_not_active", "the impersonation request has ended")
	// ErrImpersonationWrongPath は、承認の経路の違う操作（本人の承認を operators の依頼に、など）。
	ErrImpersonationWrongPath = errs.WithCode(errs.KindConflict, "wrong_approval_path", "the operation does not match the approval path")
	// ErrImpersonationSelfApproval は依頼者・本人による運営者の承認。
	ErrImpersonationSelfApproval = errs.WithCode(errs.KindPermissionDenied, "self_approval", "the requester and the subject cannot approve")
	// ErrImpersonationTarget は、本人が無い・使えない・自分自身（区別しない。ADR 0022）。
	ErrImpersonationTarget = errs.New(errs.KindNotFound, "impersonation target")
)

// RequestPolicy は依頼の時間と承認の設定（iam.yaml の oidc.impersonation。ADR 0135）。0 の時間は既定。
type RequestPolicy struct {
	PendingTTL, WindowDefault, WindowMax time.Duration
	// Unconsented は本人の許諾なしの経路（operators）を許すか。Approvers はその運営者の承認の必須数（0〜3）。
	Unconsented bool
	Approvers   int
	// NotifyHoldMax は本人への通知を保留できる最長（0 なら保留できない）。
	NotifyHoldMax time.Duration
}

func (p RequestPolicy) pendingTTL() time.Duration {
	return ttlOr(p.PendingTTL, DefaultImpersonationPendingTTL)
}

// windows は連携先 cl で使う代理できる時間の既定と上限を返す。連携先の上限は realm の上限を超えない。
func (p RequestPolicy) windows(pol ExchangePolicy) (def, maxW time.Duration) {
	maxW = ttlOr(p.WindowMax, DefaultImpersonationWindowMax)
	if pol.ImpersonationWindowMax > 0 {
		maxW = min(maxW, time.Duration(pol.ImpersonationWindowMax)*time.Second)
	}
	def = ttlOr(p.WindowDefault, DefaultImpersonationWindow)
	if pol.ImpersonationWindowDefault > 0 {
		def = time.Duration(pol.ImpersonationWindowDefault) * time.Second
	}
	return min(def, maxW), maxW
}

// ImpersonationStatus は依頼の今の状態を返す。
func ImpersonationStatus(r port.ImpersonationRequest, now time.Time) string {
	switch {
	case r.RevokedAt != nil:
		return RequestRevoked
	case r.DeniedAt != nil:
		return RequestDenied
	case r.ApprovedAt != nil:
		if r.EndsAt != nil && now.Before(*r.EndsAt) {
			return RequestApproved
		}
		return RequestEnded
	case now.Before(r.PendingUntil):
		return RequestPending
	}
	return RequestExpired
}

// ImpersonationLive は、依頼が終わっていない（承認待ちか、承認済みで期限内）かを返す。
func ImpersonationLive(r port.ImpersonationRequest, now time.Time) bool {
	s := ImpersonationStatus(r, now)
	return s == RequestPending || s == RequestApproved
}

// NotifyHeld は、依頼の本人への通知を今保留しているかを返す。
func NotifyHeld(r port.ImpersonationRequest, now time.Time) bool {
	return r.NotifyHoldUntil != nil && now.Before(*r.NotifyHoldUntil)
}

// NewImpersonationRequest は依頼の作成の中身。依頼者・本人・連携先は server が引く。
type NewImpersonationRequest struct {
	Requester port.User
	// Target は本人。無い本人は呼び出し側が ErrImpersonationTarget にする。
	Target    port.User
	Client    port.Client
	Reason    string
	Reference string
	Approval  string
	// Window は代理できる時間（0 なら連携先の既定）。
	Window time.Duration
	// NotifyHoldUntil は本人への通知を保留する期限（operators のときだけ）。
	NotifyHoldUntil *time.Time
}

func (t *Tokens) requestPolicy() (RequestPolicy, error) {
	if t.Impersonation == nil || !t.TokenExchange {
		return RequestPolicy{}, ErrExchangeNotAllowed
	}
	return t.Impersonation.Requests, nil
}

// impersonationTargetUsable は本人になりすませるか（自分自身・削除の予定・停止・有効期間の外は不可）。
func impersonationTargetUsable(ctx context.Context, tx port.Tx, requester, target port.User, now time.Time) (bool, error) {
	if target.ID == "" || target.ID == requester.ID || target.DeletionScheduledAt != nil {
		return false, nil
	}
	if _, err := accountstate.Check(ctx, tx, target, now, now); err != nil {
		if errors.Is(err, accountstate.ErrInactive) || errors.As(err, new(*accountstate.UnavailableError)) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// CreateImpersonationRequest は依頼を作る。承認の経路が operators で必須数が 0 なら、作った時点で承認済みにする。
// 本人へは通知を出すか、保留するなら保留の終わりに出す出来事を予約する。
func (t *Tokens) CreateImpersonationRequest(ctx context.Context, tx port.Tx, in NewImpersonationRequest, actor audit.Actor,
	requestID string) (port.ImpersonationRequest, error) {
	p, err := t.requestPolicy()
	if err != nil {
		return port.ImpersonationRequest{}, err
	}
	now := t.Clock.Now()
	pol, ok := ParseExchangePolicy(in.Client.TokenExchange)
	if !ok || !pol.Impersonation || in.Client.AuthMethod == port.ClientAuthNone {
		return port.ImpersonationRequest{}, ErrImpersonationClient
	}
	switch in.Approval {
	case port.ImpersonationApprovalUser:
	case port.ImpersonationApprovalOperators:
		if !p.Unconsented {
			return port.ImpersonationRequest{}, ErrUnconsentedDisabled
		}
	default:
		return port.ImpersonationRequest{}, ErrImpersonationApproval
	}
	if n := utf8.RuneCountInString(in.Reason); n == 0 || n > MaxImpersonationReason || utf8.RuneCountInString(in.Reference) > MaxImpersonationReference {
		return port.ImpersonationRequest{}, ErrImpersonationReason
	}
	def, maxW := p.windows(pol)
	window := in.Window
	if window == 0 {
		window = def
	}
	if window < MinImpersonationWindow || window > maxW || window%time.Second != 0 {
		return port.ImpersonationRequest{}, ErrImpersonationWindow
	}
	if in.NotifyHoldUntil != nil {
		if in.Approval != port.ImpersonationApprovalOperators || p.NotifyHoldMax <= 0 || !in.NotifyHoldUntil.After(now) ||
			in.NotifyHoldUntil.After(now.Add(p.NotifyHoldMax)) {
			return port.ImpersonationRequest{}, ErrNotifyHold
		}
	}
	usable, err := impersonationTargetUsable(ctx, tx, in.Requester, in.Target, now)
	if err != nil {
		return port.ImpersonationRequest{}, err
	}
	if !usable {
		return port.ImpersonationRequest{}, ErrImpersonationTarget
	}
	// 同じ依頼者・本人・連携先で、終わっていない依頼は 1 つまで（それより前の依頼は終わっているので、最新だけを見る）。
	last, err := tx.ImpersonationRequests().Latest(ctx, in.Client.RealmID, in.Requester.ID, in.Target.ID, in.Client.ID)
	if err == nil && ImpersonationLive(last, now) {
		return port.ImpersonationRequest{}, ErrImpersonationRequestExists
	}
	if err != nil && !errors.Is(err, errs.NotFound) {
		return port.ImpersonationRequest{}, err
	}
	r := port.ImpersonationRequest{ID: id.New(id.ImpersonationRequest), PublicID: id.NewExternal(id.ImpersonationRequest),
		RealmID: in.Client.RealmID, RequesterID: in.Requester.ID, UserID: in.Target.ID, ClientID: in.Client.ID, Reason: in.Reason,
		Reference: in.Reference, Approval: in.Approval, Window: window, CreatedAt: now, PendingUntil: now.Add(p.pendingTTL())}
	if in.NotifyHoldUntil != nil {
		h := in.NotifyHoldUntil.UTC()
		r.NotifyHoldUntil = &h
	}
	if r.Approval == port.ImpersonationApprovalOperators && p.Approvers <= 0 {
		approve(&r, now)
	}
	if err := tx.ImpersonationRequests().Create(ctx, r); err != nil {
		return port.ImpersonationRequest{}, err
	}
	details := map[string]any{"request_id": r.PublicID, "user_id": in.Target.PublicID, "client_id": in.Client.PublicID, "approval": r.Approval,
		"window_seconds": int64(r.Window / time.Second), "reason": r.Reason, "approved": r.ApprovedAt != nil}
	if r.Reference != "" {
		details["reference"] = r.Reference
	}
	if r.NotifyHoldUntil != nil {
		details["notify_hold_until"] = r.NotifyHoldUntil.Format(time.RFC3339)
	}
	if _, err := eventlog.Record(ctx, tx, t.Clock, audit.Event{Type: "impersonation.requested", Result: audit.ResultSuccess, RealmID: r.RealmID,
		Actor: actor, RequestID: requestID, Details: details}); err != nil {
		return port.ImpersonationRequest{}, err
	}
	if r.NotifyHoldUntil != nil {
		err = eventlog.Schedule(ctx, tx, t.Clock, r.RealmID, r.ID, EventImpersonationDisclosed, *r.NotifyHoldUntil,
			map[string]any{"request_id": r.PublicID, "user_id": in.Target.PublicID})
		return r, err
	}
	return r, t.notifyUser(ctx, tx, in.Target, notify.TypeImpersonationRequested, r.PublicID, now)
}

// approve は依頼を承認済みにする（代理できる時間は今から）。
func approve(r *port.ImpersonationRequest, now time.Time) {
	at, end := now, now.Add(r.Window)
	r.ApprovedAt, r.EndsAt = &at, &end
}

// ConsentImpersonation は本人の承認。window が正なら代理できる時間を短くする（長くはできない）。
func (t *Tokens) ConsentImpersonation(ctx context.Context, tx port.Tx, r port.ImpersonationRequest, window time.Duration, actor audit.Actor,
	requestID string) (port.ImpersonationRequest, error) {
	if _, err := t.requestPolicy(); err != nil {
		return r, err
	}
	now := t.Clock.Now()
	if r.Approval != port.ImpersonationApprovalUser {
		return r, ErrImpersonationWrongPath
	}
	if ImpersonationStatus(r, now) != RequestPending {
		return r, ErrImpersonationNotPending
	}
	if window != 0 {
		if window < MinImpersonationWindow || window > r.Window || window%time.Second != 0 {
			return r, ErrImpersonationWindow
		}
		r.Window = window
	}
	at := now
	r.ConsentedAt = &at
	approve(&r, now)
	if err := tx.ImpersonationRequests().Update(ctx, r); err != nil {
		return r, err
	}
	_, err := eventlog.Record(ctx, tx, t.Clock, audit.Event{Type: "impersonation.consented", Result: audit.ResultSuccess, RealmID: r.RealmID,
		Actor: actor, RequestID: requestID, Details: map[string]any{"request_id": r.PublicID, "window_seconds": int64(r.Window / time.Second),
			"ends_at": r.EndsAt.UTC().Format(time.RFC3339)}})
	return r, err
}

// DenyImpersonation は本人の拒否。
func (t *Tokens) DenyImpersonation(ctx context.Context, tx port.Tx, r port.ImpersonationRequest, actor audit.Actor,
	requestID string) (port.ImpersonationRequest, error) {
	if _, err := t.requestPolicy(); err != nil {
		return r, err
	}
	now := t.Clock.Now()
	if r.Approval != port.ImpersonationApprovalUser {
		return r, ErrImpersonationWrongPath
	}
	if ImpersonationStatus(r, now) != RequestPending {
		return r, ErrImpersonationNotPending
	}
	at := now
	r.DeniedAt = &at
	if err := tx.ImpersonationRequests().Update(ctx, r); err != nil {
		return r, err
	}
	_, err := eventlog.Record(ctx, tx, t.Clock, audit.Event{Type: "impersonation.denied", Result: audit.ResultSuccess, RealmID: r.RealmID,
		Actor: actor, RequestID: requestID, Details: map[string]any{"request_id": r.PublicID}})
	return r, err
}

// ApproveImpersonation は運営者の承認（承認の経路が operators の依頼）。承認の数が必須数以上になれば承認済みにする。
// 同じ運営者の 2 度目の承認は数えない（何もせずに返す）。
func (t *Tokens) ApproveImpersonation(ctx context.Context, tx port.Tx, r port.ImpersonationRequest, approver port.User, actor audit.Actor,
	requestID string) (port.ImpersonationRequest, error) {
	p, err := t.requestPolicy()
	if err != nil {
		return r, err
	}
	now := t.Clock.Now()
	if r.Approval != port.ImpersonationApprovalOperators {
		return r, ErrImpersonationWrongPath
	}
	if !p.Unconsented {
		return r, ErrUnconsentedDisabled
	}
	if approver.ID == r.RequesterID || approver.ID == r.UserID {
		return r, ErrImpersonationSelfApproval
	}
	if ImpersonationStatus(r, now) != RequestPending {
		return r, ErrImpersonationNotPending
	}
	if slices.ContainsFunc(r.Approvals, func(a port.ImpersonationApproval) bool { return a.UserID == approver.ID }) {
		return r, nil
	}
	r.Approvals = append(r.Approvals, port.ImpersonationApproval{UserID: approver.ID, At: now})
	if len(r.Approvals) >= p.Approvers {
		approve(&r, now)
	}
	if err := tx.ImpersonationRequests().Update(ctx, r); err != nil {
		return r, err
	}
	details := map[string]any{"request_id": r.PublicID, "approvals": len(r.Approvals), "required": p.Approvers, "approved": r.ApprovedAt != nil}
	if r.EndsAt != nil {
		details["ends_at"] = r.EndsAt.UTC().Format(time.RFC3339)
	}
	_, err = eventlog.Record(ctx, tx, t.Clock, audit.Event{Type: "impersonation.approved", Result: audit.ResultSuccess, RealmID: r.RealmID,
		Actor: actor, RequestID: requestID, Details: details})
	return r, err
}

// RevokeImpersonation は依頼を取り消す。発行済みのなりすましのトークンも、次の検証から使えない。既に取り消していれば何もしない。
func (t *Tokens) RevokeImpersonation(ctx context.Context, tx port.Tx, r port.ImpersonationRequest, actor audit.Actor,
	requestID string) (port.ImpersonationRequest, error) {
	if _, err := t.requestPolicy(); err != nil {
		return r, err
	}
	now := t.Clock.Now()
	switch ImpersonationStatus(r, now) {
	case RequestRevoked:
		return r, nil
	case RequestPending, RequestApproved:
	default:
		return r, ErrImpersonationNotActive
	}
	at := now
	r.RevokedAt, r.RevokedBy = &at, actor.Type+":"+actor.ID
	if err := tx.ImpersonationRequests().Update(ctx, r); err != nil {
		return r, err
	}
	_, err := eventlog.Record(ctx, tx, t.Clock, audit.Event{Type: "impersonation.revoked", Result: audit.ResultSuccess, RealmID: r.RealmID,
		Actor: actor, RequestID: requestID, Details: map[string]any{"request_id": r.PublicID}})
	return r, err
}

// DiscloseImpersonation は通知の保留が終わった依頼を本人に知らせる（予約した出来事の Handler）。依頼が消えていれば何もしない。
func (t *Tokens) DiscloseImpersonation(ctx context.Context, tx port.Tx, e port.ScheduledEvent, _ map[string]any) error {
	if t.Impersonation == nil {
		return eventlog.ErrSkip
	}
	r, err := tx.ImpersonationRequests().Get(ctx, e.RealmID, e.Ref)
	if errors.Is(err, errs.NotFound) {
		return eventlog.ErrSkip
	}
	if err != nil {
		return err
	}
	u, err := tx.Users().Get(ctx, r.RealmID, r.UserID)
	if errors.Is(err, errs.NotFound) {
		return eventlog.ErrSkip
	}
	if err != nil {
		return err
	}
	return t.notifyUser(ctx, tx, u, notify.TypeImpersonationDisclosed, r.PublicID, t.Clock.Now())
}

// impersonationRequestFor は、なりすましの要求に使う依頼を引き、承認済みで窓の内にあり、依頼者・本人・連携先が合うかを
// 確かめる。合わなければ ok が偽。
func impersonationRequestFor(ctx context.Context, tx port.Tx, realmID, publicID string, operator, target port.User, cl port.Client,
	now time.Time) (port.ImpersonationRequest, bool, error) {
	if publicID == "" || !id.Valid(id.ImpersonationRequest, publicID) {
		return port.ImpersonationRequest{}, false, nil
	}
	r, err := tx.ImpersonationRequests().GetByPublicID(ctx, realmID, publicID)
	if errors.Is(err, errs.NotFound) {
		return port.ImpersonationRequest{}, false, nil
	}
	if err != nil {
		return port.ImpersonationRequest{}, false, err
	}
	ok := r.RequesterID == operator.ID && r.UserID == target.ID && r.ClientID == cl.ID && ImpersonationStatus(r, now) == RequestApproved
	return r, ok, nil
}

// notifyUser は本人に依頼の知らせを出す（確認済みの全メールへ。なりすましの知らせと同じ形）。
func (t *Tokens) notifyUser(ctx context.Context, tx port.Tx, u port.User, typ, requestPublicID string, now time.Time) error {
	if t.Impersonation == nil || t.Impersonation.Notify == nil {
		return nil
	}
	return t.enqueueToVerified(ctx, tx, t.Impersonation.Notify,
		port.Notification{Type: typ, RealmID: u.RealmID, UserID: u.PublicID, ImpersonationRequestID: requestPublicID}, u, now)
}
