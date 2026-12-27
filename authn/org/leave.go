package org

import (
	"context"
	"errors"

	"github.com/imohiyoko/iam/authn/hook"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// 退会・除名・オーナーの譲渡（design.md 4.10、ADR 0059）。

// Membership の終了の理由。
const (
	EndedLeft       = "left"
	EndedRemoved    = "removed"
	EndedOrgDeleted = "org_deleted"
	// EndedAccountDeleted はユーザーの削除で終えたこと（4.10）。
	EndedAccountDeleted = "account_deleted"
)

var (
	// ErrLastOwner は最後のオーナーを外そうとしたこと。先に譲るか Org を削除する（4.10）。
	ErrLastOwner = errs.WithCode(errs.KindFailedPrecondition, "last_owner", "transfer ownership or delete the org first")
	// ErrNotMember は譲渡先が active なメンバーでないこと。
	ErrNotMember = errs.WithCode(errs.KindFailedPrecondition, "not_member", "target is not an active member")
)

// Ended は Membership を終えた結果。
type Ended struct {
	Membership port.Membership
	// Sessions は個人 Org に移したセッションの ID（呼び出し側が検証結果のキャッシュを消す）。
	Sessions []string
}

// Leave は本人が共有 Org から退会する（4.10。個人ユーザーには常に許す）。最後のオーナーは抜けられない。
func (s *Service) Leave(ctx context.Context, tx port.Tx, o port.Org, m port.Membership, actor audit.Actor, requestID string) (Ended, error) {
	return s.end(ctx, tx, o, m, EndedLeft, actor, requestID)
}

// Remove は Org の管理者 by が target を除名する（ended_reason = removed）。本人と、owner でない管理者からの owner は対象にできない。
func (s *Service) Remove(ctx context.Context, tx port.Tx, o port.Org, by, target port.Membership, actor audit.Actor, requestID string) (Ended, error) {
	if err := ManageMember(by, target); err != nil {
		return Ended{}, err
	}
	return s.end(ctx, tx, o, target, EndedRemoved, actor, requestID)
}

// end は Membership を終える。終了の時刻を有効期間の終わりにし、結び付けたメールを外し、
// その Org を active にしているセッションを個人 Org に移す（4.10）。その Org の範囲のロールの付与と Org の Group の所属も外す
// （戻ってきたときに古い権限が蘇らないように。ADR 0064）。
func (s *Service) end(ctx context.Context, tx port.Tx, o port.Org, m port.Membership, reason string, actor audit.Actor, requestID string) (Ended, error) {
	if err := Suspendable(o); err != nil {
		return Ended{}, err
	}
	if m.Status == port.MembershipEnded {
		return Ended{}, errs.New(errs.KindNotFound, "membership")
	}
	if m.Role == port.OrgOwner && m.Status == port.MembershipActive && reason != EndedOrgDeleted && reason != EndedAccountDeleted {
		n, err := tx.Memberships().CountActive(ctx, o.RealmID, o.ID, port.OrgOwner)
		if err != nil {
			return Ended{}, err
		}
		if n <= 1 {
			return Ended{}, ErrLastOwner
		}
	}
	u, err := tx.Users().Get(ctx, o.RealmID, m.UserID)
	if err != nil {
		return Ended{}, err
	}
	// 管理ユーザーは自分では抜けられない。Org が除名・削除すれば個人ユーザーに戻す（ADR 0076）。
	managed := IsManaged(u, o)
	if managed && reason == EndedLeft {
		return Ended{}, ErrManagedUser
	}
	// pre_membership_end は本人の離脱と除名のときだけ呼ぶ（Org やアカウントの削除は止めない。11.8）。
	if (reason == EndedLeft || reason == EndedRemoved) && s.Hooks.Has(port.HookPreMembershipEnd) {
		_, err := s.Hooks.Run(ctx, port.HookInput{Hook: port.HookPreMembershipEnd, UserID: u.PublicID, OrgID: o.PublicID,
			MembershipID: m.PublicID, EndReason: reason})
		var denied *hook.DeniedError
		if errors.As(err, &denied) {
			return Ended{}, errs.WithCode(errs.KindFailedPrecondition, "membership_end_held", "a flow hook held the membership end")
		}
		if err != nil {
			return Ended{}, err
		}
	}
	now := s.Clock.Now()
	m.Status, m.EndedReason, m.EmailID, m.ManagementRequestedAt, m.UpdatedAt = port.MembershipEnded, reason, "", nil, now
	if m.ValidUntil == nil || m.ValidUntil.After(now) {
		m.ValidUntil = new(now)
	}
	if err := tx.Memberships().Update(ctx, m); err != nil {
		return Ended{}, err
	}
	if err := dropSCIMUser(ctx, tx, o, u.ID); err != nil {
		return Ended{}, err
	}
	if managed && reason != EndedAccountDeleted {
		if err := s.release(ctx, tx, o, m, u, actor, requestID); err != nil {
			return Ended{}, err
		}
		u.ManagedOrgID, u.ManagedAt = "", nil
	}
	bindings, groups, err := dropOrgAuthz(ctx, tx, o, u.ID)
	if err != nil {
		return Ended{}, err
	}
	var moved []string
	if reason != EndedAccountDeleted { // 削除するユーザーのセッションは消える
		p, err := s.EnsurePersonal(ctx, tx, u, requestID)
		if err != nil {
			return Ended{}, err
		}
		if moved, err = tx.Sessions().MoveOrg(ctx, o.RealmID, u.ID, o.ID, p.ID); err != nil {
			return Ended{}, err
		}
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{
		Type: "membership.ended", Result: audit.ResultSuccess, RealmID: o.RealmID, OrgID: o.PublicID, Actor: actor, RequestID: requestID,
		Details: map[string]any{"membership_id": m.PublicID, "user_id": u.PublicID, "reason": reason, "bindings_removed": bindings,
			"groups_left": groups},
	})
	return Ended{Membership: m, Sessions: moved}, err
}

// dropOrgAuthz はユーザーの、Org の範囲のロールの付与と、Org の Group の所属を消し、その数を返す。
func dropOrgAuthz(ctx context.Context, tx port.Tx, o port.Org, userID string) (int, int, error) {
	bs, err := tx.RoleBindings().ListByPrincipal(ctx, o.RealmID, port.PrincipalUser, userID)
	if err != nil {
		return 0, 0, err
	}
	nb := 0
	for _, b := range bs {
		if b.OrgID == o.ID {
			if err := tx.RoleBindings().Delete(ctx, o.RealmID, b.ID); err != nil {
				return 0, 0, err
			}
			nb++
		}
	}
	gs, err := tx.Groups().ListByMember(ctx, o.RealmID, port.PrincipalUser, userID)
	if err != nil {
		return 0, 0, err
	}
	ng := 0
	for _, g := range gs {
		if g.OrgID == o.ID {
			if err := tx.Groups().RemoveMember(ctx, o.RealmID, g.ID, port.PrincipalUser, userID); err != nil {
				return 0, 0, err
			}
			ng++
		}
	}
	return nb, ng, nil
}

// Transfer は owner の from から、同じ Org の active なメンバー to にオーナーを譲る（4.10）。to は owner に、from は admin になる。
// 権限（org:transfer）は呼び出し側が見る。
func (s *Service) Transfer(ctx context.Context, tx port.Tx, o port.Org, from, to port.Membership, actor audit.Actor, requestID string) (port.Membership, port.Membership, error) {
	if err := Suspendable(o); err != nil {
		return port.Membership{}, port.Membership{}, err
	}
	if from.Role != port.OrgOwner {
		return port.Membership{}, port.Membership{}, errs.WithCode(errs.KindPermissionDenied, errs.CodePermissionDenied, "only an owner can transfer")
	}
	if from.UserID == to.UserID {
		return port.Membership{}, port.Membership{}, ErrSelfTarget
	}
	if to.OrgID != o.ID || to.Status != port.MembershipActive {
		return port.Membership{}, port.Membership{}, ErrNotMember
	}
	now := s.Clock.Now()
	to.Role, to.UpdatedAt = port.OrgOwner, now
	from.Role, from.UpdatedAt = port.OrgAdmin, now
	if err := tx.Memberships().Update(ctx, to); err != nil {
		return port.Membership{}, port.Membership{}, err
	}
	if err := tx.Memberships().Update(ctx, from); err != nil {
		return port.Membership{}, port.Membership{}, err
	}
	_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{
		Type: "org.ownership_transferred", Result: audit.ResultSuccess, RealmID: o.RealmID, OrgID: o.PublicID, Actor: actor, RequestID: requestID,
		Details: map[string]any{"from_membership_id": from.PublicID, "to_membership_id": to.PublicID},
	})
	return from, to, err
}

// Deletable はユーザーを削除できるかを確かめる（account.UserOrgs）。共有 Org の最後のオーナーの間は ErrLastOwner（4.10）。
func (s *Service) Deletable(ctx context.Context, tx port.Tx, u port.User) error {
	ms, err := tx.Memberships().ListByUser(ctx, u.RealmID, u.ID)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Status != port.MembershipActive || m.Role != port.OrgOwner {
			continue
		}
		o, err := tx.Orgs().Get(ctx, u.RealmID, m.OrgID)
		if err != nil {
			return err
		}
		if o.Kind == port.OrgPersonal || o.DeletedAt != nil {
			continue
		}
		n, err := tx.Memberships().CountActive(ctx, u.RealmID, o.ID, port.OrgOwner)
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastOwner
		}
	}
	return nil
}

// Release は削除するユーザーの共有 Org の所属を account_deleted で終え、個人 Org を削除する（account.UserOrgs）。
// 猶予期間の間に最後のオーナーになっていても終える（Org は運営者が引き継ぐ）。
func (s *Service) Release(ctx context.Context, tx port.Tx, u port.User, actor audit.Actor, requestID string) error {
	ms, err := tx.Memberships().ListByUser(ctx, u.RealmID, u.ID)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	for _, m := range ms {
		if m.Status == port.MembershipEnded {
			continue
		}
		o, err := tx.Orgs().Get(ctx, u.RealmID, m.OrgID)
		if err != nil {
			return err
		}
		if o.Kind == port.OrgShared {
			if _, err := s.end(ctx, tx, o, m, EndedAccountDeleted, actor, requestID); err != nil {
				return err
			}
			continue
		}
		m.Status, m.EndedReason, m.EmailID, m.ValidUntil, m.UpdatedAt = port.MembershipEnded, EndedAccountDeleted, "", new(now), now
		if err := tx.Memberships().Update(ctx, m); err != nil {
			return err
		}
		if err := tx.Orgs().SetDeletion(ctx, o.RealmID, o.ID, new(now), new(now), now); err != nil {
			return err
		}
	}
	return nil
}
