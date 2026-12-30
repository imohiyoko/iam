package account

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// ユーザーの境界のイベントの種類（scheduled_events に予約し、時刻の後に監査ログへ出す。4.8）。
// Org・Membership は接頭辞が org.・membership. になる（Target）。
const (
	EventSuspensionStarted = "user.suspension_started"
	EventSuspensionEnded   = "user.suspension_ended"
	EventValidityStarted   = "user.validity_started"
	EventValidityEnded     = "user.validity_ended"
)

const (
	maxReason      = 1000
	maxExternalRef = 200
	maxScope       = 20
	maxSelfRelease = 10
)

var (
	ErrUnknownCategory = errs.WithCode(errs.KindInvalid, "unknown_category", "unknown suspension category")
	ErrInvalidPeriod   = errs.WithCode(errs.KindInvalid, "invalid_period", "end must be after start and in the future")
	// ErrReason は理由が空か長すぎる（管理操作は理由を必須にする。4.13）。
	ErrReason             = errs.WithCode(errs.KindInvalid, "invalid_reason", "reason is required and at most 1000 bytes")
	ErrExternalRefTooLong = errs.WithCode(errs.KindInvalid, "invalid_external_ref", "external_ref too long")
	// ErrInvalidScope は適用範囲が使えない（ユーザー以外の停止、多すぎる、知らない連携先・名前空間。ADR 0130）。
	ErrInvalidScope = errs.WithCode(errs.KindInvalid, "invalid_scope", "scope is only for user suspensions, at most 20 clients and 20 namespaces")
	// ErrInvalidSelfRelease は本人による解除のきっかけが使えない（ユーザー以外の停止、多すぎる、名前の形が違う。ADR 0130）。
	// ErrInvalidEffect は効き方が使えない（知らない値、印だけの停止に適用範囲・本人による解除を付けた。ADR 0130）。
	ErrStartInPast        = errs.WithCode(errs.KindInvalid, "start_in_past", "a scheduled suspension must start in the future")
	ErrInvalidEffect      = errs.WithCode(errs.KindInvalid, "invalid_effect", "effect must be empty or flag, and a flag has no scope or self_release")
	ErrInvalidSelfRelease = errs.WithCode(errs.KindInvalid, "invalid_self_release", "self_release is only for user suspensions, at most 10 triggers of [a-z][a-z0-9_]* up to 64 bytes")
)

// ValidTrigger は本人による解除のきっかけの名前の形（英小文字で始まる英小文字・数字・_、64 バイトまで）。
func ValidTrigger(t string) bool {
	if t == "" || len(t) > 64 || t[0] < 'a' || t[0] > 'z' {
		return false
	}
	for _, c := range []byte(t) {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// Suspend は停止の指定。
type Suspend struct {
	Category string
	// Reason は内部向けの理由（監査ログに出し、本人には見せない）。
	Reason string
	// StartsAt は nil か過去なら今から。未来なら予約。
	StartsAt *time.Time
	// Scheduled は予約としてだけ受ける（StartsAt が無いか過ぎていれば、今から止めずに ErrStartInPast）。
	Scheduled bool
	// EndsAt は nil なら無期限。
	EndsAt *time.Time
	// Duration は 0 でなければ、始まりからの長さ（EndsAt の代わり。両方は渡さない。ADR 0164）。
	Duration time.Duration
	// ExternalRef は外部のシステムの参照。同じ対象・種別・参照の停止があれば、新しく作らずそれを返す（冪等）。
	ExternalRef string
	// Scope は適用範囲（ADR 0130）。ゼロ値なら全体。範囲を限れるのはユーザーの停止だけ。Clients は連携先の公開の
	// client_id で渡し、保存の前に内部 ID にする（知らない連携先は ErrInvalidScope）。名前空間の形は呼び出し側で確かめる。
	Scope port.SuspensionScope
	// SelfRelease は本人が解除できるきっかけ（ADR 0130）。空なら本人は解除できない。本人が解除できるのはユーザーの停止だけ。
	SelfRelease []string
	// Effect は効き方（ADR 0130）。空なら止める。port.SuspensionEffectFlag なら印だけ（何も止めず、本人には出さない）。
	Effect string
}

// Categories は使える停止の種別。
func (s *Service) Categories() []string {
	return append(slices.Clone(accountstate.BuiltinCategories), s.ExtraCategories...)
}

// Target は停止の対象（design.md 4.7）。
type Target struct {
	Type     port.SuspensionTarget
	ID       string // 内部 ID
	PublicID string // 監査ログに出す公開 ID
	// OrgPublicID は、停止を Org の出来事にする（その Org の監査ログに出す）ときの、Org の公開 ID。Org の管理者による停止だけ。
	OrgPublicID string
	// OrgID は OrgPublicID の Org の内部 ID（停止の行に残す）。
	OrgID string
}

// UserTarget はユーザーの停止の対象。
func UserTarget(u port.User) Target {
	return Target{Type: port.SuspensionTargetUser, ID: u.ID, PublicID: u.PublicID}
}

// label は監査ログのイベントの種類と詳細の鍵の接頭辞（user.suspended、org_id など）。
func (t Target) label() string { return string(t.Type) }

// SuspendUser はユーザーを停止する（Suspend）。
func (s *Service) SuspendUser(ctx context.Context, tx port.Tx, realmID string, u port.User, in Suspend, actor audit.Actor, requestID string) (port.Suspension, bool, error) {
	return s.Suspend(ctx, tx, realmID, UserTarget(u), in, actor, requestID)
}

// Suspend は対象を停止する。2つ目の戻り値は新しく作ったか（ExternalRef で既存を返したときは false）。
// 停止中かは時刻から計算するので、予約や終わりの時刻は scheduled_events の処理の遅れに左右されない（4.7、4.8）。
// 呼び出し側は確定の後に session.Manager.Forget で検証結果のキャッシュを消す。
func (s *Service) Suspend(ctx context.Context, tx port.Tx, realmID string, t Target, in Suspend, actor audit.Actor, requestID string) (port.Suspension, bool, error) {
	if !slices.Contains(s.Categories(), in.Category) {
		return port.Suspension{}, false, ErrUnknownCategory
	}
	if !validReason(in.Reason) {
		return port.Suspension{}, false, ErrReason
	}
	if len(in.ExternalRef) > maxExternalRef {
		return port.Suspension{}, false, ErrExternalRefTooLong
	}
	if !in.Scope.Global() && (t.Type != port.SuspensionTargetUser || len(in.Scope.Clients) > maxScope || len(in.Scope.Namespaces) > maxScope) {
		return port.Suspension{}, false, ErrInvalidScope
	}
	if len(in.SelfRelease) > 0 && (t.Type != port.SuspensionTargetUser || len(in.SelfRelease) > maxSelfRelease ||
		slices.ContainsFunc(in.SelfRelease, func(x string) bool { return !ValidTrigger(x) })) {
		return port.Suspension{}, false, ErrInvalidSelfRelease
	}
	if (in.Effect != "" && in.Effect != port.SuspensionEffectFlag) || (in.Effect == port.SuspensionEffectFlag && (!in.Scope.Global() || len(in.SelfRelease) > 0)) {
		return port.Suspension{}, false, ErrInvalidEffect
	}
	now := s.Clock.Now()
	start := now
	if in.StartsAt != nil && in.StartsAt.After(now) {
		start = *in.StartsAt
	}
	if in.Duration != 0 {
		if in.EndsAt != nil || in.Duration < 0 {
			return port.Suspension{}, false, ErrInvalidPeriod
		}
		end := start.Add(in.Duration)
		in.EndsAt = &end
	}
	if in.EndsAt != nil && (!in.EndsAt.After(start) || !in.EndsAt.After(now) || in.EndsAt.UTC().Year() > 9999) { // RFC 3339 で書けない時刻は、保存すると読めなくなる
		return port.Suspension{}, false, ErrInvalidPeriod
	}
	if in.ExternalRef != "" {
		if x, ok, err := byExternalRef(ctx, tx, realmID, t, in.Category, in.ExternalRef); err != nil || ok {
			return x, false, err
		}
	}
	if in.Scheduled && !start.After(now) {
		return port.Suspension{}, false, ErrStartInPast
	}
	// 最後の使える realm:owner は止めない（止めると管理 API だけでは realm を管理できる人がいなくなる。予約も同じ）。
	if t.Type == port.SuspensionTargetUser && s.Roles != nil && in.Effect != port.SuspensionEffectFlag {
		last, err := s.Roles.IsLastOwner(ctx, tx, realmID, t.ID, now)
		if err != nil {
			return port.Suspension{}, false, err
		}
		if last {
			return port.Suspension{}, false, ErrLastRealmOwner
		}
	}
	scope, err := internalScope(ctx, tx, realmID, in.Scope)
	if err != nil {
		return port.Suspension{}, false, err
	}
	sp := port.Suspension{
		ID: id.New(id.Suspension), PublicID: id.NewExternal(id.Suspension), RealmID: realmID,
		TargetType: t.Type, TargetID: t.ID, Category: in.Category, Reason: in.Reason,
		ExternalRef: in.ExternalRef, StartsAt: start, EndsAt: in.EndsAt, CreatedBy: actor.ID, CreatedAt: now, Scope: scope,
		SelfRelease: dedupe(in.SelfRelease), Effect: in.Effect, OrgID: t.OrgID,
	}
	if err := tx.Suspensions().Create(ctx, sp); err != nil {
		return port.Suspension{}, false, err
	}
	key := t.label() + "_id"
	boundary := map[string]any{key: t.PublicID, "suspension_id": sp.PublicID, "category": sp.Category}
	if t.OrgPublicID != "" {
		boundary["org_id"] = t.OrgPublicID
	}
	// ログインを止めない停止は、境界のイベントで連携先に知らせない（SSF の account-disabled など。ADR 0130）。
	if !sp.BlocksLogin() {
		boundary["blocks_login"] = false
	}
	if start.After(now) {
		if err := eventlog.Schedule(ctx, tx, s.Clock, realmID, sp.PublicID, t.label()+".suspension_started", start, boundary); err != nil {
			return port.Suspension{}, false, err
		}
	}
	if sp.EndsAt != nil {
		if err := eventlog.Schedule(ctx, tx, s.Clock, realmID, sp.PublicID, t.label()+".suspension_ended", *sp.EndsAt, boundary); err != nil {
			return port.Suspension{}, false, err
		}
	}
	details := map[string]any{key: t.PublicID, "suspension_id": sp.PublicID, "category": sp.Category, "reason": sp.Reason,
		"starts_at": sp.StartsAt.UTC().Format(time.RFC3339Nano)}
	if sp.EndsAt != nil {
		details["ends_at"] = sp.EndsAt.UTC().Format(time.RFC3339Nano)
	}
	if sp.ExternalRef != "" {
		details["external_ref"] = sp.ExternalRef
	}
	if !sp.Scope.Global() {
		details["scope"] = map[string]any{"clients": in.Scope.Clients, "namespaces": in.Scope.Namespaces}
	}
	if len(sp.SelfRelease) > 0 {
		details["self_release"] = sp.SelfRelease
	}
	if sp.Effect != "" {
		details["effect"] = sp.Effect
	}
	if !sp.BlocksLogin() {
		details["blocks_login"] = false
	}
	return sp, true, s.recordOrg(ctx, tx, realmID, t.OrgPublicID, t.label()+".suspended", actor, requestID, details)
}

func dedupe(xs []string) []string {
	var out []string
	for _, x := range xs {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// internalScope は適用範囲の連携先を公開の client_id から内部 ID にする。
func internalScope(ctx context.Context, tx port.Tx, realmID string, in port.SuspensionScope) (port.SuspensionScope, error) {
	out := port.SuspensionScope{Namespaces: slices.Clone(in.Namespaces)}
	for _, c := range in.Clients {
		cl, err := tx.Clients().GetByPublicID(ctx, realmID, c)
		if errors.Is(err, errs.NotFound) {
			return port.SuspensionScope{}, ErrInvalidScope
		}
		if err != nil {
			return port.SuspensionScope{}, err
		}
		if !slices.Contains(out.Clients, cl.ID) {
			out.Clients = append(out.Clients, cl.ID)
		}
	}
	return out, nil
}

func validReason(r string) bool { return strings.TrimSpace(r) != "" && len(r) <= maxReason }

func byExternalRef(ctx context.Context, tx port.Tx, realmID string, t Target, category, ref string) (port.Suspension, bool, error) {
	ss, err := tx.Suspensions().ListByTarget(ctx, realmID, t.Type, t.ID)
	if err != nil {
		return port.Suspension{}, false, err
	}
	for _, x := range ss {
		if x.Category == category && x.ExternalRef == ref {
			return x, true, nil
		}
	}
	return port.Suspension{}, false, nil
}

// LiftSuspension は停止を解除する。既に解除・終了していれば何もせずそのまま返す。予約した境界のイベントは取り消す。
// reason は解除の理由（停止の行に保存し、監査ログに出す。ADR 0130）。本人が自分の停止を解除できないことと、種別ごとの権限は呼び出し側で確かめる（4.7、4.11）。
// Org の管理者による停止（sp.OrgID）の解除は、だれが解除しても、その Org の監査ログにも出す（ADR 0141）。
func (s *Service) LiftSuspension(ctx context.Context, tx port.Tx, realmID string, sp port.Suspension, reason string, actor audit.Actor, requestID string) (port.Suspension, error) {
	if !validReason(reason) {
		return port.Suspension{}, ErrReason
	}
	now := s.Clock.Now()
	if sp.LiftedAt != nil || (sp.EndsAt != nil && !sp.EndsAt.After(now)) {
		return sp, nil
	}
	if err := tx.Suspensions().Lift(ctx, realmID, sp.ID, now, actor.ID, reason); err != nil {
		return port.Suspension{}, err
	}
	if _, err := tx.ScheduledEvents().CancelByRef(ctx, realmID, sp.PublicID); err != nil {
		return port.Suspension{}, err
	}
	sp.LiftedAt, sp.LiftedBy, sp.LiftReason = &now, actor.ID, reason
	details := map[string]any{"suspension_id": sp.PublicID, "category": sp.Category, "reason": reason}
	publicID, err := TargetPublicID(ctx, tx, realmID, sp)
	if err != nil {
		return port.Suspension{}, err
	}
	details[string(sp.TargetType)+"_id"] = publicID
	var orgPublicID string
	if sp.OrgID != "" {
		o, err := tx.Orgs().Get(ctx, realmID, sp.OrgID)
		if err != nil && !errors.Is(err, errs.NotFound) {
			return port.Suspension{}, err
		}
		orgPublicID = o.PublicID
	}
	return sp, s.recordOrg(ctx, tx, realmID, orgPublicID, string(sp.TargetType)+".suspension_lifted", actor, requestID, details)
}

// TargetPublicID は停止の対象の公開 ID を返す。
func TargetPublicID(ctx context.Context, tx port.Tx, realmID string, sp port.Suspension) (string, error) {
	switch sp.TargetType {
	case port.SuspensionTargetUser:
		u, err := tx.Users().Get(ctx, realmID, sp.TargetID)
		return u.PublicID, err
	case port.SuspensionTargetOrg:
		o, err := tx.Orgs().Get(ctx, realmID, sp.TargetID)
		return o.PublicID, err
	case port.SuspensionTargetMembership:
		m, err := tx.Memberships().Get(ctx, realmID, sp.TargetID)
		return m.PublicID, err
	case port.SuspensionTargetServiceAccount:
		// サービスアカウントの ID は外部 ID（ADR 0045）。
		return sp.TargetID, nil
	}
	return "", errs.New(errs.KindInternal, "unknown suspension target %q", sp.TargetType)
}

// SetValidity はユーザーの有効期間を置き換える（nil は制限なし。4.8）。境界のイベントを予約し直す。
// 呼び出し側は確定の後に session.Manager.Forget で検証結果のキャッシュを消す。
func (s *Service) SetValidity(ctx context.Context, tx port.Tx, realmID string, u port.User, from, until *time.Time, actor audit.Actor, requestID string) (port.User, error) {
	if err := ValidPeriod(from, until); err != nil {
		return port.User{}, err
	}
	now := s.Clock.Now()
	// 最後の使える realm:owner には、いずれ使えなくなる有効期間を付けない（制限を外すのはよい）。
	if until != nil || (from != nil && from.After(now)) {
		last, err := s.lastOwner(ctx, tx, u)
		if err != nil {
			return port.User{}, err
		}
		if last {
			return port.User{}, ErrLastRealmOwner
		}
	}
	if err := tx.Users().SetValidity(ctx, realmID, u.ID, from, until, now); err != nil {
		return port.User{}, err
	}
	u.ValidFrom, u.ValidUntil, u.UpdatedAt = from, until, now
	return u, s.ValidityChanged(ctx, tx, realmID, UserTarget(u), from, until, actor, requestID)
}

// ValidPeriod は有効期間の終わりが始まりより後であることを確かめる。
func ValidPeriod(from, until *time.Time) error {
	if from != nil && until != nil && !until.After(*from) {
		return ErrInvalidPeriod
	}
	return nil
}

// ValidityChanged は対象の有効期間を置き換えたことを監査ログに残し、境界のイベント（<対象>.validity_started・
// _ended）を予約し直す（4.8）。有効期間の保存は呼び出し側が同じトランザクションで行う。
func (s *Service) ValidityChanged(ctx context.Context, tx port.Tx, realmID string, t Target, from, until *time.Time, actor audit.Actor, requestID string) error {
	now := s.Clock.Now()
	ref := "validity:" + t.PublicID
	if _, err := tx.ScheduledEvents().CancelByRef(ctx, realmID, ref); err != nil {
		return err
	}
	key := t.label() + "_id"
	boundary := map[string]any{key: t.PublicID}
	details := map[string]any{key: t.PublicID, "valid_from": nil, "valid_until": nil}
	if from != nil {
		details["valid_from"] = from.UTC().Format(time.RFC3339Nano)
		if from.After(now) {
			if err := eventlog.Schedule(ctx, tx, s.Clock, realmID, ref, t.label()+".validity_started", *from, boundary); err != nil {
				return err
			}
		}
	}
	if until != nil {
		details["valid_until"] = until.UTC().Format(time.RFC3339Nano)
		if until.After(now) {
			if err := eventlog.Schedule(ctx, tx, s.Clock, realmID, ref, t.label()+".validity_ended", *until, boundary); err != nil {
				return err
			}
		}
	}
	return s.record(ctx, tx, realmID, t.label()+".validity_changed", actor, requestID, details)
}
