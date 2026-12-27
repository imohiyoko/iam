package org

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	accountstate "github.com/imohiyoko/iam/account/state"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// Org の人事システムからの従業員の反映（フィーチャー scim、ADR 0137）のうち、ユーザーと Membership の側。
//
// 扱えるのは、SCIM で作ったか引き取った管理ユーザー（scim_resources に載っているもの）だけ。無効（active: false）は Membership の
// 停止、有効はその解除、削除は除名（管理を手放し、個人ユーザーに戻す）。Org の管理者や運営者が付けた停止には触れない。

// EventMemberProvisioned は SCIM でメンバーになった（adopted なら、既にいた管理ユーザーを引き取った）こと。
const EventMemberProvisioned = "org.member.provisioned"

// scimRef は SCIM が付けた停止の external_ref の接頭辞。SCIM が解除できるのはこれだけ。
const scimRef = "scim:"

const (
	scimSuspendReason = "deactivated by the org's directory (SCIM)"
	scimLiftReason    = "activated by the org's directory (SCIM)"
)

var (
	// ErrProvisionOwner は SCIM で owner を止める・外そうとしたこと。
	ErrProvisionOwner = errs.WithCode(errs.KindPermissionDenied, "owner_protected", "an owner cannot be deactivated or removed by provisioning")
	// ErrUserNameTaken はアドレスが、この Org の管理ユーザーでない（か、既に反映した）ユーザーのものであること。
	ErrUserNameTaken = errs.WithCode(errs.KindConflict, "user_name_taken", "the address belongs to another user")
)

// Provisioned は SCIM が扱うユーザー。
type Provisioned struct {
	User       port.User
	Membership port.Membership
	Resource   port.SCIMResource
	// Email は userName にするアドレス（この Org で使うメール。結び付けが無ければ primary）。
	Email string
	// Active は今この Org に入れるか（停止・有効期間・削除の予定から計算する）。
	Active bool
}

// Provision は email のユーザーを o の管理ユーザーとメンバーにする（入社）。email のドメインは o が証明済みであること。
// 既にいる人は、この Org の active なメンバーで管理ユーザーのときだけ引き取る（個人ユーザーは黙って取り込まない）。
func (s *Service) Provision(ctx context.Context, tx port.Tx, o port.Org, email, externalID string, actor audit.Actor, requestID string) (Provisioned, error) {
	if err := Suspendable(o); err != nil {
		return Provisioned{}, err
	}
	email, err := account.NormalizeEmail(email)
	if err != nil {
		return Provisioned{}, err
	}
	if err := s.managedAddress(ctx, tx, o, email); err != nil {
		return Provisioned{}, err
	}
	var u port.User
	switch e, err := s.Accounts.FindByEmail(ctx, tx, o.RealmID, email); {
	case err == nil:
		if u, err = s.adoptable(ctx, tx, o, e); err != nil {
			return Provisioned{}, err
		}
		m, err := tx.Memberships().GetByUserOrg(ctx, o.RealmID, u.ID, o.ID)
		if err != nil {
			return Provisioned{}, err
		}
		if _, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventMemberProvisioned, Result: audit.ResultSuccess, RealmID: o.RealmID,
			OrgID: o.PublicID, Actor: actor, RequestID: requestID,
			Details: map[string]any{"membership_id": m.PublicID, "user_id": u.PublicID, "role": string(m.Role), "adopted": true}}); err != nil {
			return Provisioned{}, err
		}
	case errors.Is(err, errs.NotFound):
		if err := s.checkAdd(ctx, tx, o, spanOf(nil, nil), ""); err != nil {
			return Provisioned{}, err
		}
		// Org 専用 SSO での登録と同じく、Org が証明したドメインを根拠に確認済みとする（ADR 0077）。
		c, err := s.Accounts.CreateWithEmail(ctx, tx, o.RealmID, email, port.VerifiedViaSSO, actor, requestID)
		if err != nil {
			return Provisioned{}, err
		}
		u = c.User
		if _, err := s.admit(ctx, tx, o, u, c.Email.ID, EventMemberProvisioned, actor, requestID); err != nil {
			return Provisioned{}, err
		}
	default:
		return Provisioned{}, err
	}
	now := s.Clock.Now()
	if err := tx.SCIMResources().Create(ctx, port.SCIMResource{RealmID: o.RealmID, OrgID: o.ID, Kind: port.SCIMUser, ResourceID: u.ID,
		ExternalID: externalID, CreatedAt: now, UpdatedAt: now}); err != nil {
		return Provisioned{}, err
	}
	return s.Provisioned(ctx, tx, o, u.PublicID)
}

// adoptable はメール e のユーザーを SCIM で引き取れるかを確かめ、そのユーザーを返す。
func (s *Service) adoptable(ctx context.Context, tx port.Tx, o port.Org, e port.UserEmail) (port.User, error) {
	u, err := tx.Users().Get(ctx, o.RealmID, e.UserID)
	if err != nil {
		return port.User{}, err
	}
	if e.VerifiedAt == nil || !IsManaged(u, o) {
		return port.User{}, ErrUserNameTaken
	}
	m, err := tx.Memberships().GetByUserOrg(ctx, o.RealmID, u.ID, o.ID)
	if errors.Is(err, errs.NotFound) || (err == nil && m.Status != port.MembershipActive) {
		return port.User{}, ErrUserNameTaken
	}
	if err != nil {
		return port.User{}, err
	}
	// この Org で使うメールでなければ、返す userName が求めたものと変わってしまう。
	used, err := usedEmail(ctx, tx, m)
	if err != nil {
		return port.User{}, err
	}
	if used.ID != e.ID {
		return port.User{}, ErrUserNameTaken
	}
	switch _, err := tx.SCIMResources().Get(ctx, o.RealmID, o.ID, port.SCIMUser, u.ID); {
	case err == nil:
		return port.User{}, ErrUserNameTaken
	case !errors.Is(err, errs.NotFound):
		return port.User{}, err
	}
	return u, nil
}

// usedEmail は Membership が Org で使うメール（結び付けたもの。無ければ primary）を返す。
func usedEmail(ctx context.Context, tx port.Tx, m port.Membership) (port.UserEmail, error) {
	es, err := tx.Emails().ListByUser(ctx, m.RealmID, m.UserID)
	if err != nil {
		return port.UserEmail{}, err
	}
	i := slices.IndexFunc(es, func(e port.UserEmail) bool {
		return (m.EmailID != "" && e.ID == m.EmailID) || (m.EmailID == "" && e.IsPrimary)
	})
	if i < 0 {
		return port.UserEmail{}, errs.New(errs.KindNotFound, "email")
	}
	return es[i], nil
}

// Provisioned は SCIM が扱うユーザーを公開 ID で返す。SCIM で作った（引き取った）ものでなければ errs.NotFound。
func (s *Service) Provisioned(ctx context.Context, tx port.Tx, o port.Org, userPublicID string) (Provisioned, error) {
	u, err := tx.Users().GetByPublicID(ctx, o.RealmID, userPublicID)
	if err != nil {
		return Provisioned{}, err
	}
	r, err := tx.SCIMResources().Get(ctx, o.RealmID, o.ID, port.SCIMUser, u.ID)
	if err != nil {
		return Provisioned{}, err
	}
	return s.provisioned(ctx, tx, o, u, r)
}

// ProvisionedByEmail は userName が email のユーザーを返す。無ければ errs.NotFound。
func (s *Service) ProvisionedByEmail(ctx context.Context, tx port.Tx, o port.Org, email string) (Provisioned, error) {
	email, err := account.NormalizeEmail(email)
	if err != nil {
		return Provisioned{}, errs.New(errs.KindNotFound, "user")
	}
	e, err := s.Accounts.FindByEmail(ctx, tx, o.RealmID, email)
	if err != nil {
		return Provisioned{}, err
	}
	r, err := tx.SCIMResources().Get(ctx, o.RealmID, o.ID, port.SCIMUser, e.UserID)
	if err != nil {
		return Provisioned{}, err
	}
	p, err := s.ProvisionedOf(ctx, tx, o, r)
	if err == nil && p.Email != email {
		err = errs.New(errs.KindNotFound, "user")
	}
	return p, err
}

// ProvisionedOf は scim_resources の行 r のユーザーを返す。
func (s *Service) ProvisionedOf(ctx context.Context, tx port.Tx, o port.Org, r port.SCIMResource) (Provisioned, error) {
	u, err := tx.Users().Get(ctx, o.RealmID, r.ResourceID)
	if err != nil {
		return Provisioned{}, err
	}
	return s.provisioned(ctx, tx, o, u, r)
}

func (s *Service) provisioned(ctx context.Context, tx port.Tx, o port.Org, u port.User, r port.SCIMResource) (Provisioned, error) {
	m, err := tx.Memberships().GetByUserOrg(ctx, o.RealmID, u.ID, o.ID)
	if err != nil {
		return Provisioned{}, err
	}
	e, err := usedEmail(ctx, tx, m)
	if err != nil {
		return Provisioned{}, err
	}
	addr, err := s.Accounts.EmailAddress(ctx, tx, e)
	if err != nil {
		return Provisioned{}, err
	}
	out := Provisioned{User: u, Membership: m, Resource: r, Email: addr, Active: true}
	now := s.Clock.Now()
	if u.Status != port.UserActive || u.DeletionScheduledAt != nil {
		out.Active = false
		return out, nil
	}
	for _, t := range []struct {
		typ         port.SuspensionTarget
		id          string
		from, until *time.Time
	}{{port.SuspensionTargetUser, u.ID, u.ValidFrom, u.ValidUntil}, {port.SuspensionTargetMembership, m.ID, m.ValidFrom, m.ValidUntil}} {
		_, err := accountstate.CheckWindow(ctx, tx, o.RealmID, t.typ, t.id, t.from, t.until, now, now)
		if _, ok := errors.AsType[*accountstate.UnavailableError](err); ok {
			out.Active = false
		} else if err != nil {
			return Provisioned{}, err
		}
	}
	return out, nil
}

// SetProvisionedActive は p を無効にする（Membership を止める）か、有効に戻す（SCIM が付けた停止だけを解く）。
// 変えたら true。呼び出し側は確定の後にセッションの検証結果のキャッシュを消す。
func (s *Service) SetProvisionedActive(ctx context.Context, tx port.Tx, o port.Org, p Provisioned, active bool, actor audit.Actor, requestID string) (bool, error) {
	open, err := s.scimSuspensions(ctx, tx, p.Membership)
	if err != nil {
		return false, err
	}
	if active {
		return len(open) > 0, s.liftSCIM(ctx, tx, o, open, actor, requestID)
	}
	if len(open) > 0 {
		return false, nil
	}
	if p.Membership.Role == port.OrgOwner {
		return false, ErrProvisionOwner
	}
	// external_ref は停止ごとに変える（解いた後の、同じ参照の停止は作られないため）。
	_, _, err = s.Accounts.Suspend(ctx, tx, o.RealmID, MembershipTarget(p.Membership), account.Suspend{Category: accountstate.CategoryCustomerRequest,
		Reason: scimSuspendReason, ExternalRef: scimRef + id.NewExternal(id.Suspension)}, actor, requestID)
	return err == nil, err
}

// scimSuspensions は m の、SCIM が付けた、まだ終わっていない停止を返す。
func (s *Service) scimSuspensions(ctx context.Context, tx port.Tx, m port.Membership) ([]port.Suspension, error) {
	ss, err := tx.Suspensions().ListByTarget(ctx, m.RealmID, port.SuspensionTargetMembership, m.ID)
	return slices.DeleteFunc(ss, func(x port.Suspension) bool { return x.LiftedAt != nil || !strings.HasPrefix(x.ExternalRef, scimRef) }), err
}

func (s *Service) liftSCIM(ctx context.Context, tx port.Tx, o port.Org, ss []port.Suspension, actor audit.Actor, requestID string) error {
	for _, x := range ss {
		if _, err := s.Accounts.LiftSuspension(ctx, tx, o.RealmID, x, scimLiftReason, actor, requestID); err != nil {
			return err
		}
	}
	return nil
}

// Deprovision は p を o から外す（除名）。管理を手放し、個人ユーザーに戻す。
func (s *Service) Deprovision(ctx context.Context, tx port.Tx, o port.Org, p Provisioned, actor audit.Actor, requestID string) error {
	if p.Membership.Role == port.OrgOwner {
		return ErrProvisionOwner
	}
	// SCIM の停止は解いておく（後で招き直したときに、解ける人のいない停止が残らないように）。
	open, err := s.scimSuspensions(ctx, tx, p.Membership)
	if err != nil {
		return err
	}
	if err := s.liftSCIM(ctx, tx, o, open, actor, requestID); err != nil {
		return err
	}
	_, err = s.end(ctx, tx, o, p.Membership, EndedRemoved, actor, requestID)
	return err
}

// dropSCIMUser はユーザーの SCIM の対応を外す（無ければ何もしない）。
func dropSCIMUser(ctx context.Context, tx port.Tx, o port.Org, userID string) error {
	err := tx.SCIMResources().Delete(ctx, o.RealmID, o.ID, port.SCIMUser, userID)
	if errors.Is(err, errs.NotFound) {
		return nil
	}
	return err
}

// dropSCIMGroups は o の Group の SCIM の対応をすべて外す（Org の削除）。
func dropSCIMGroups(ctx context.Context, tx port.Tx, o port.Org) error {
	const page = 200
	for {
		rs, err := tx.SCIMResources().List(ctx, o.RealmID, o.ID, port.SCIMGroup, 0, page)
		if err != nil {
			return err
		}
		for _, r := range rs {
			if err := tx.SCIMResources().Delete(ctx, o.RealmID, o.ID, port.SCIMGroup, r.ResourceID); err != nil {
				return err
			}
		}
		if len(rs) < page {
			return nil
		}
	}
}
