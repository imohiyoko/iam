package manage

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// 付与と Group の所属の有効期間（ADR 0138）。効くかどうかは判定のたびに時刻から決まる（authz/check）。期限が来た行を消して
// 監査ログに残すのは後始末で、遅れても判定は変わらない。

// ErrInvalidValidity は有効期間が正しくない（終わりが始まりより後でない、終わりが過去、期間を付けられない主体）。
var ErrInvalidValidity = errs.WithCode(errs.KindInvalid, "invalid_validity", "invalid validity period")

func validPeriod(p port.Period, now time.Time) error {
	if p.Expired(now) || (p.From != nil && p.Until != nil && !p.Until.After(*p.From)) {
		return ErrInvalidValidity
	}
	return nil
}

// periodDetails は有効期間を監査ログの詳細に足す。
func periodDetails(details map[string]any, p port.Period) {
	if p.From != nil {
		details["valid_from"] = p.From.UTC().Format(time.RFC3339Nano)
	}
	if p.Until != nil {
		details["valid_until"] = p.Until.UTC().Format(time.RFC3339Nano)
	}
}

// PrincipalPublicID は主体の内部 ID を公開 ID にする。消えた主体は空。
func PrincipalPublicID(ctx context.Context, tx port.Tx, realmID string, t port.PrincipalType, internalID string) (string, error) {
	var pub string
	var err error
	switch t {
	case port.PrincipalUser:
		var u port.User
		u, err = tx.Users().Get(ctx, realmID, internalID)
		pub = u.PublicID
	case port.PrincipalGroup:
		var g port.Group
		g, err = tx.Groups().Get(ctx, realmID, internalID)
		pub = g.PublicID
	case port.PrincipalServiceAccount:
		// サービスアカウントの ID は外部 ID（ADR 0045）。
		return internalID, nil
	default:
		return "", nil
	}
	if errors.Is(err, errs.NotFound) {
		return "", nil
	}
	return pub, err
}

// ExpireBindingDue は期限の来た付与を消す（eventlog.Handler）。先に消えていれば何もしない。
func (s *Service) ExpireBindingDue(ctx context.Context, tx port.Tx, e port.ScheduledEvent, details map[string]any) error {
	publicID, _ := details["binding_id"].(string)
	b, err := tx.RoleBindings().GetByPublicID(ctx, e.RealmID, publicID)
	if errors.Is(err, errs.NotFound) || (err == nil && !b.Valid.Expired(s.Clock.Now())) {
		return eventlog.ErrSkip
	}
	if err != nil {
		return err
	}
	return removeExpiredBinding(ctx, tx, b, details)
}

func removeExpiredBinding(ctx context.Context, tx port.Tx, b port.RoleBinding, details map[string]any) error {
	name, err := DisplayRole(ctx, tx, b.RealmID, b.Role)
	if err != nil && !errors.Is(err, errs.NotFound) {
		return err
	}
	pid, err := PrincipalPublicID(ctx, tx, b.RealmID, b.PrincipalType, b.PrincipalID)
	if err != nil {
		return err
	}
	details["role"], details["principal_type"], details["principal_id"] = name, string(b.PrincipalType), pid
	if b.ResourceType != "" {
		details["resource_type"], details["resource_id"] = b.ResourceType, b.ResourceID
	}
	periodDetails(details, b.Valid)
	if err := orgDetail(ctx, tx, b.RealmID, b.OrgID, details); err != nil {
		return err
	}
	return tx.RoleBindings().Delete(ctx, b.RealmID, b.ID)
}

// orgDetail は Org（内部 ID。空なら realm の範囲）の公開 ID を詳細に足す。
func orgDetail(ctx context.Context, tx port.Tx, realmID, orgID string, details map[string]any) error {
	if orgID == "" {
		return nil
	}
	o, err := tx.Orgs().Get(ctx, realmID, orgID)
	if errors.Is(err, errs.NotFound) {
		return nil
	}
	details["org_id"] = o.PublicID
	return err
}

// ExpireMemberDue は期限の来た Group の所属を消す（eventlog.Handler）。先に外れたか、付け直されて期限が変わっていれば何もしない。
func (s *Service) ExpireMemberDue(ctx context.Context, tx port.Tx, e port.ScheduledEvent, details map[string]any) error {
	groupID, _ := details["group_id"].(string)
	typ, _ := details["member_type"].(string)
	memberID, _ := details["member_id"].(string)
	g, err := tx.Groups().GetByPublicID(ctx, e.RealmID, groupID)
	if err == nil && typ == string(port.PrincipalUser) {
		var u port.User
		u, err = tx.Users().GetByPublicID(ctx, e.RealmID, memberID)
		memberID = u.ID
	}
	if errors.Is(err, errs.NotFound) {
		return eventlog.ErrSkip
	}
	if err != nil {
		return err
	}
	m, ok, err := membership(ctx, tx, g, check.Principal{Type: port.PrincipalType(typ), ID: memberID})
	if err != nil {
		return err
	}
	if !ok || !m.Valid.Expired(s.Clock.Now()) {
		return eventlog.ErrSkip
	}
	return removeExpiredMember(ctx, tx, g, m, details)
}

func removeExpiredMember(ctx context.Context, tx port.Tx, g port.Group, m port.GroupMember, details map[string]any) error {
	periodDetails(details, m.Valid)
	if err := orgDetail(ctx, tx, g.RealmID, g.OrgID, details); err != nil {
		return err
	}
	return tx.Groups().RemoveMember(ctx, g.RealmID, g.ID, m.MemberType, m.MemberID)
}

func membership(ctx context.Context, tx port.Tx, g port.Group, p check.Principal) (port.GroupMember, bool, error) {
	gs, err := tx.Groups().ListByMember(ctx, g.RealmID, p.Type, p.ID)
	if err != nil {
		return port.GroupMember{}, false, err
	}
	i := slices.IndexFunc(gs, func(x port.MemberGroup) bool { return x.ID == g.ID })
	if i < 0 {
		return port.GroupMember{}, false, nil
	}
	return port.GroupMember{GroupID: g.ID, MemberType: p.Type, MemberID: p.ID, Valid: gs[i].Valid}, true, nil
}

// clearExpiredBinding は、b と同じ付与（ロール・主体・範囲）が期限の後も残っていれば、後始末を待たずに消して b を作れるようにする。
func (s *Service) clearExpiredBinding(ctx context.Context, tx port.Tx, sc Scope, b port.RoleBinding) error {
	bs, err := tx.RoleBindings().ListByPrincipal(ctx, b.RealmID, b.PrincipalType, b.PrincipalID)
	if err != nil {
		return err
	}
	for _, x := range bs {
		if x.Role != b.Role || x.OrgID != b.OrgID || x.ResourceType != b.ResourceType || x.ResourceID != b.ResourceID || !x.Valid.Expired(s.Clock.Now()) {
			continue
		}
		details := map[string]any{"binding_id": x.PublicID}
		if err := removeExpiredBinding(ctx, tx, x, details); err != nil {
			return err
		}
		return s.record(ctx, tx, sc, Actor{Audit: audit.Actor{Type: "system"}}, eventlog.EventBindingExpired, details)
	}
	return nil
}

// clearExpiredMember は、期限の後も残っている所属を、後始末を待たずに消す。
func (s *Service) clearExpiredMember(ctx context.Context, tx port.Tx, sc Scope, g port.Group, t Target) error {
	m, ok, err := membership(ctx, tx, g, t.Principal)
	if err != nil || !ok || !m.Valid.Expired(s.Clock.Now()) {
		return err
	}
	details := map[string]any{"group_id": g.PublicID, "member_type": string(m.MemberType), "member_id": t.PublicID}
	if err := removeExpiredMember(ctx, tx, g, m, details); err != nil {
		return err
	}
	return s.record(ctx, tx, sc, Actor{Audit: audit.Actor{Type: "system"}}, eventlog.EventMemberExpired, details)
}

// standing は付与が now に効いていて、期限が無いか。最後の realm:owner を守る判定では、これだけを数える（期限付きの付与だけが
// 残ると、期限が来たときに realm を管理できる人がいなくなるため）。
func standing(b port.RoleBinding, now time.Time) bool { return b.Valid.Lasts(now, nil) }
