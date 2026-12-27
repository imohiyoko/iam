package eventlog

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/port"
)

// 期限の来た付与と Group の所属の後始末の出来事（ADR 0138）。後始末（Handler）は authz/manage が行う。予約は authz のほかに
// アカウントの統合（authn）もするので、ここに置く。
const (
	EventBindingExpired = "role.binding_expired"
	EventMemberExpired  = "group.member_expired"
)

// ScheduleBindingExpiry は付与の期限の後始末を予約する。期限が無ければ何もしない。付与が先に消えても予約は残り、発火したときに
// 何もしない。
func ScheduleBindingExpiry(ctx context.Context, tx port.Tx, clk clock.Clock, b port.RoleBinding) error {
	if b.Valid.Until == nil {
		return nil
	}
	return Schedule(ctx, tx, clk, b.RealmID, "role_binding:"+b.PublicID, EventBindingExpired, *b.Valid.Until, map[string]any{"binding_id": b.PublicID})
}

// ScheduleMemberExpiry は Group の所属の期限の後始末を予約する。until が nil なら何もしない。主体は公開 ID で渡す。
func ScheduleMemberExpiry(ctx context.Context, tx port.Tx, clk clock.Clock, g port.Group, t port.PrincipalType, memberPublicID string, until *time.Time) error {
	if until == nil {
		return nil
	}
	return Schedule(ctx, tx, clk, g.RealmID, "group_member:"+g.PublicID+":"+memberPublicID, EventMemberExpired, *until,
		map[string]any{"group_id": g.PublicID, "member_type": string(t), "member_id": memberPublicID})
}
