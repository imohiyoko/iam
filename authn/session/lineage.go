package session

import (
	"context"
	"errors"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// ログインの系列の終わりの記録（ADR 0136）。
//
// 系列（sid）の終わりは、終わり方（ログアウト・失効・寿命・無操作）によらず session.ended を1回だけ残す。
// 発行のときに期限の時刻で予約し（scheduled_events）、予約が残っている間を「まだ終わりを記録していない」の印にする：
//
//   - 期限より前に終わったら、予約を取り消せたときだけ記録する（取り消すものが無ければ、もう記録している）
//   - 停止・有効期間の外では記録しない（セッションは失効せず、解ければ同じ系列が続く）。その間に期限が来れば、期限の終わりになる
//   - 予約の時刻が来たら、使われて期限が延びていれば予約し直し、過ぎていれば記録する

// EventEnded はログインの系列が終わった出来事。
const EventEnded = "session.ended"

// 期限による終わりの理由。
const (
	// ReasonExpired は認証の時刻からの寿命（制限つきのセッションではその期限）を過ぎたこと。
	ReasonExpired = "expired"
	// ReasonIdle は無操作の期限を過ぎたこと。
	ReasonIdle = "idle_timeout"
)

var systemActor = audit.Actor{Type: "system"}

// LineageID は s のログインの系列の ID。系列を持つ前の行ではセッションの ID。
func LineageID(s port.Session) string {
	if s.SID == "" {
		return s.ID
	}
	return s.SID
}

func endRef(sid string) string { return "session_end:" + sid }

// endsAt は、これ以上使われなければ s が期限で使えなくなる時刻と理由。
func (l OrgLimits) endsAt(s port.Session) (time.Time, string) {
	at, reason := s.ExpiresAt, ReasonExpired
	if l.AbsoluteLifetime > 0 {
		at = earliest(at, s.AuthenticatedAt.Add(l.AbsoluteLifetime))
	}
	if l.IdleTimeout > 0 {
		if idle := s.LastSeenAt.Add(l.IdleTimeout); idle.Before(at) {
			at, reason = idle, ReasonIdle
		}
	}
	return at, reason
}

// scheduleEnd は s の系列の終わりを、今の期限で予約し直す。s は系列の今のセッション。
func (m *Manager) scheduleEnd(ctx context.Context, tx port.Tx, s port.Session, lim OrgLimits) error {
	sid := LineageID(s)
	if _, err := tx.ScheduledEvents().CancelByRef(ctx, s.RealmID, endRef(sid)); err != nil {
		return err
	}
	subject, err := userActor(ctx, tx, s.RealmID, s.PrincipalID)
	if err != nil {
		return err
	}
	at, _ := lim.endsAt(s)
	return eventlog.Schedule(ctx, tx, m.Clock, s.RealmID, endRef(sid), EventEnded, at, map[string]any{"sid": sid, "user_id": subject.ID})
}

// recordEnd は s の系列の終わりを、まだ記録していなければ記録する。
func (m *Manager) recordEnd(ctx context.Context, tx port.Tx, s port.Session, reason string, actor audit.Actor, requestID string) error {
	n, err := tx.ScheduledEvents().CancelByRef(ctx, s.RealmID, endRef(LineageID(s)))
	if err != nil || n == 0 {
		return err
	}
	subject, err := userActor(ctx, tx, s.RealmID, s.PrincipalID)
	if err != nil {
		return err
	}
	return m.writeEnd(ctx, tx, s, actor, requestID, map[string]any{"reason": reason, "user_id": subject.ID})
}

func (m *Manager) writeEnd(ctx context.Context, tx port.Tx, s port.Session, actor audit.Actor, requestID string, details map[string]any) error {
	var orgPublicID string
	if s.ActiveOrgID != "" {
		o, err := tx.Orgs().Get(ctx, s.RealmID, s.ActiveOrgID)
		if err != nil && !errors.Is(err, errs.NotFound) {
			return err
		}
		orgPublicID = o.PublicID
	}
	_, err := eventlog.Record(ctx, tx, m.Clock, audit.Event{Type: EventEnded, Result: audit.ResultSuccess, RealmID: s.RealmID, OrgID: orgPublicID,
		Actor: actor, SessionID: s.ID, SID: LineageID(s), RequestID: requestID, Details: details})
	return err
}

// EndDue は予約した系列の終わりの時刻に呼ばれる（eventlog.Scheduler の Handler）。使われて期限が延びていれば予約し直す。
// 記録は自分で行うので、いつも eventlog.ErrSkip を返す。
func (m *Manager) EndDue(ctx context.Context, tx port.Tx, e port.ScheduledEvent, details map[string]any) error {
	sid, _ := details["sid"].(string)
	d := map[string]any{"reason": ReasonExpired, "user_id": details["user_id"]}
	s, err := tx.Sessions().GetCurrentBySID(ctx, e.RealmID, sid)
	if errors.Is(err, errs.NotFound) {
		// 予約の処理が長く止まり、終わったセッションの保持期間も過ぎている。
		d["ended_at"] = formatTime(e.FireAt)
		return skipped(m.writeEnd(ctx, tx, port.Session{RealmID: e.RealmID, SID: sid}, systemActor, "", d))
	}
	if err != nil {
		return err
	}
	now := m.Clock.Now()
	at, reason := time.Time{}, ""
	if s.RevokedAt != nil && !now.Before(*s.RevokedAt) {
		at, reason = *s.RevokedAt, s.RevokeReason
	} else {
		lim, err := m.limits(ctx, tx, s.RealmID, s.ActiveOrgID, s)
		if errors.Is(err, errs.NotFound) {
			lim, err = m.limits(ctx, tx, s.RealmID, "", s) // Org が消えている
		}
		if err != nil {
			return err
		}
		if at, reason = lim.endsAt(s); now.Before(at) {
			return skipped(m.scheduleEnd(ctx, tx, s, lim))
		}
	}
	d["reason"], d["ended_at"] = reason, formatTime(at)
	return skipped(m.writeEnd(ctx, tx, s, systemActor, "", d))
}

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func skipped(err error) error {
	if err != nil {
		return err
	}
	return eventlog.ErrSkip
}
