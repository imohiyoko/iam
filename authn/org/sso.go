package org

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// Org 専用 SSO（design.md 11.3、ADR 0077）。connection の中身（OIDC の設定、フロー）は authn/oauth が扱い、
// ここでは Org の側（connection の持ち主、登録した人を管理ユーザーにすること）を扱う。フィーチャー org_managed_users。

// 監査ログの出来事。
const (
	EventConnectionAdded   = "org.connection.added"
	EventConnectionRemoved = "org.connection.removed"
	// EventMemberJoinedSSO は Org 専用 SSO での登録でメンバーになったこと。
	EventMemberJoinedSSO = "org.member.joined_sso"
	// EventRequireSSOAutoEnabled は、Org 専用 SSO でのログインが通り、だれも締め出さないと確かめられたので、
	// ログインポリシーの require_sso を自動でオンにしたこと（ADR 0153）。
	EventRequireSSOAutoEnabled = "org.login_policy.require_sso_auto_enabled"
)

// require_sso を自動でオンにする段取り（Settings.RequireSSOAuto）。
const (
	requireSSOAutoPending = "pending"
	requireSSOAutoDone    = "done"
)

// maxAutoRequireSSOScan は、require_sso を自動でオンにしてよいかを確かめるときに見るメンバー・外部 ID の数の上限。
// 超える Org では自動ではオンにしない（Org が自分でオンにする）。ログインのたびに大きな Org を舐めないため。
const maxAutoRequireSSOScan = 2000

// 外部 ID を無効化した理由。
const (
	RevokeConnectionDeleted  = "connection_deleted"
	RevokeManagementReleased = "management_released"
)

// ErrConnectionNotFound は Org の connection が無いこと。
var ErrConnectionNotFound = errs.New(errs.KindNotFound, "connection not found")

// SSODomainVerified は email（正規化済み）のドメインを Org（内部 ID）が証明済みかを返す（oauth.OrgSSO）。
func (s *Service) SSODomainVerified(ctx context.Context, tx port.Tx, realmID, orgID, email string) (bool, error) {
	if !s.ManagedUsers {
		return false, nil
	}
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return false, nil
	}
	d, err := tx.OrgDomains().GetVerified(ctx, realmID, domain)
	if errors.Is(err, errs.NotFound) {
		return false, nil
	}
	return err == nil && d.OrgID == orgID, err
}

// AdmitSSO は Org 専用 SSO で登録したユーザーを、その Org の管理ユーザーとメンバー（メールを結び付ける）にする（oauth.OrgSSO）。
func (s *Service) AdmitSSO(ctx context.Context, tx port.Tx, orgID string, u port.User, emailID, requestID string) error {
	o, err := tx.Orgs().Get(ctx, u.RealmID, orgID)
	if err != nil {
		return err
	}
	if err := s.checkAdd(ctx, tx, o, spanOf(nil, nil), ""); err != nil {
		return err
	}
	_, err = s.admit(ctx, tx, o, u, emailID, EventMemberJoinedSSO, audit.Actor{Type: "user", ID: u.PublicID}, requestID)
	return err
}

// admit は作ったばかりのユーザー u を、o の管理ユーザーとメンバー（メールを結び付ける）にし、typ の出来事を残す。Quota は呼び出し側が見る。
func (s *Service) admit(ctx context.Context, tx port.Tx, o port.Org, u port.User, emailID, typ string, actor audit.Actor, requestID string) (port.Membership, error) {
	now := s.Clock.Now()
	m := port.Membership{ID: id.New(id.Membership), PublicID: id.NewExternal(id.Membership), RealmID: u.RealmID, OrgID: o.ID, UserID: u.ID,
		Status: port.MembershipActive, Role: port.OrgMember, EmailID: emailID, CreatedAt: now, UpdatedAt: now}
	if err := tx.Memberships().Create(ctx, m); err != nil {
		return port.Membership{}, err
	}
	if err := tx.Users().SetManagedOrg(ctx, u.RealmID, u.ID, o.ID, now); err != nil {
		return port.Membership{}, err
	}
	if _, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: o.RealmID,
		OrgID: o.PublicID, Actor: actor, RequestID: requestID,
		Details: map[string]any{"membership_id": m.PublicID, "user_id": u.PublicID, "role": string(m.Role)}}); err != nil {
		return port.Membership{}, err
	}
	return m, s.recordManaged(ctx, tx, o, EventUserManaged, m, u, actor, requestID)
}

// Connections は Org の connection を作成の順に返す。
func (s *Service) Connections(ctx context.Context, tx port.Tx, o port.Org) ([]port.Connection, error) {
	return tx.Connections().ListByOwner(ctx, o.RealmID, o.ID)
}

// Connection は Org の connection を返す。別の Org のものや realm 共通のものは ErrConnectionNotFound。
func (s *Service) Connection(ctx context.Context, tx port.Tx, o port.Org, publicID string) (port.Connection, error) {
	c, err := tx.Connections().Get(ctx, o.RealmID, publicID)
	if errors.Is(err, errs.NotFound) || (err == nil && c.OwnerOrgID != o.ID) {
		return port.Connection{}, ErrConnectionNotFound
	}
	return c, err
}

// AddConnection は oauth.Service.NewOrgConnection で作った Org の connection を置く。個人 Org には置けない。
func (s *Service) AddConnection(ctx context.Context, tx port.Tx, o port.Org, c port.Connection, max int, actor audit.Actor, requestID string) error {
	if !s.ManagedUsers {
		return ErrManagedUsersDisabled
	}
	if o.Kind == port.OrgPersonal {
		return ErrPersonalOrg
	}
	if c.OwnerOrgID != o.ID || c.RealmID != o.RealmID {
		return errors.New("org: connection belongs to another org")
	}
	cs, err := tx.Connections().ListByOwner(ctx, o.RealmID, o.ID)
	if err != nil {
		return err
	}
	if len(cs) >= max {
		return ErrConnectionLimit
	}
	if err := tx.Connections().Create(ctx, c); err != nil {
		return err
	}
	if len(cs) == 0 {
		if err := s.markRequireSSOPending(ctx, tx, o); err != nil {
			return err
		}
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventConnectionAdded, Result: audit.ResultSuccess, RealmID: o.RealmID,
		OrgID: o.PublicID, Actor: actor, RequestID: requestID, Details: map[string]any{"connection_id": c.ID}})
	return err
}

// ErrConnectionLimit は Org の connection が上限にあること。
var ErrConnectionLimit = errs.WithCode(errs.KindFailedPrecondition, "connection_limit", "the org has too many connections")

// RemoveConnection は Org の connection を消し、紐付けた外部 ID を無効化する。
func (s *Service) RemoveConnection(ctx context.Context, tx port.Tx, o port.Org, c port.Connection, actor audit.Actor, requestID string) error {
	if c.OwnerOrgID != o.ID {
		return ErrConnectionNotFound
	}
	n, err := removeConnection(ctx, tx, c, s.Clock.Now())
	if err != nil {
		return err
	}
	if err := s.markRequireSSOLegacy(ctx, tx, o); err != nil {
		return err
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventConnectionRemoved, Result: audit.ResultSuccess, RealmID: o.RealmID,
		OrgID: o.PublicID, Actor: actor, RequestID: requestID, Details: map[string]any{"connection_id": c.ID, "identities_revoked": n}})
	return err
}

func removeConnection(ctx context.Context, tx port.Tx, c port.Connection, now time.Time) (int, error) {
	n, err := tx.Identities().RevokeByConnection(ctx, c.RealmID, c.ID, now, RevokeConnectionDeleted)
	if err != nil {
		return 0, err
	}
	// ディレクトリの同期の Group の対応も外す（Group は残る。ADR 0102）。
	if _, err := tx.DirectoryGroups().DeleteByConnection(ctx, c.RealmID, c.ID); err != nil {
		return 0, err
	}
	return n, tx.Connections().Delete(ctx, c.RealmID, c.ID)
}

// PurgeConnections は Org の connection をすべて消す（Org の削除、フィーチャーの無効化の片付け。11.12）。消した数を返す。
func PurgeConnections(ctx context.Context, tx port.Tx, realmID, orgID string, now time.Time, limit int) (int, error) {
	cs, err := tx.Connections().ListByOwner(ctx, realmID, orgID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, c := range cs {
		if limit >= 0 && n >= limit {
			break
		}
		if _, err := removeConnection(ctx, tx, c, now); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// markRequireSSOPending は、Org が最初の connection を置いたときに、require_sso を自動でオンにする段取りを始める（ADR 0153）。
// 段取りがもう決まっている Org（自動でオンにした、Org が自分で決めた）と、require_sso がもうオンの Org では何もしない。
func (s *Service) markRequireSSOPending(ctx context.Context, tx port.Tx, o port.Org) error {
	st, err := SettingsOf(o)
	if err != nil || st.RequireSSOAuto != "" {
		return err
	}
	if st.LoginPolicy != nil && st.LoginPolicy.RequireSSO {
		st.RequireSSOAuto = requireSSOAutoDone
	} else {
		st.RequireSSOAuto = requireSSOAutoPending
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return tx.Orgs().SetSettings(ctx, o.RealmID, o.ID, raw, s.Clock.Now())
}

// markRequireSSOLegacy は、印の無い Org（この変更より前に connection を置いた Org。今は connection を置けば必ず印が付く）が
// connection を消したときに印を done にする。最後の connection を消して置き直しても、最初の connection として扱わない（ADR 0153）。
func (s *Service) markRequireSSOLegacy(ctx context.Context, tx port.Tx, o port.Org) error {
	o, err := tx.Orgs().Get(ctx, o.RealmID, o.ID) // 呼び出し側の o の設定は古いことがある
	if err != nil {
		return err
	}
	st, err := SettingsOf(o)
	if err != nil || st.RequireSSOAuto != "" {
		return err
	}
	st.RequireSSOAuto = requireSSOAutoDone
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return tx.Orgs().SetSettings(ctx, o.RealmID, o.ID, raw, s.Clock.Now())
}

// SSOSucceeded は、Org（内部 ID）の connection でのログインが通ったときに呼ぶ（oauth.OrgSSO）。段取りが pending なら、
// だれも締め出さないと確かめられたときに限ってログインポリシーの require_sso をオンにする（ADR 0153）。
//
// 締め出さないとは、active なメンバー全員が、その Org の connection の有効な外部 ID を持つこと（全員が SSO でログインできる）。
// 個人ユーザーのオーナーや、SSO をまだ一度も通っていない管理ユーザーがいれば、オンにせず pending のまま次のログインで確かめ直す。
// ログインポリシー（org_login_policy）か管理ユーザー（org_managed_users）が止まっていれば何もしない。
func (s *Service) SSOSucceeded(ctx context.Context, tx port.Tx, realmID, orgID, requestID string) error {
	if !s.LoginPolicies || !s.ManagedUsers {
		return nil
	}
	o, err := tx.Orgs().Get(ctx, realmID, orgID)
	if err != nil || len(o.Settings) == 0 {
		return err
	}
	st, err := SettingsOf(o)
	if err != nil || st.RequireSSOAuto != requireSSOAutoPending {
		return err
	}
	enabled := false
	if st.LoginPolicy != nil && st.LoginPolicy.RequireSSO { // 念のため（UpdateSettings で done にしている）
		st.RequireSSOAuto = requireSSOAutoDone
	} else {
		ok, err := s.everyoneUsesSSO(ctx, tx, o)
		if err != nil || !ok {
			return err
		}
		if st.LoginPolicy == nil {
			st.LoginPolicy = &LoginPolicy{}
		}
		st.LoginPolicy.RequireSSO, st.RequireSSOAuto, enabled = true, requireSSOAutoDone, true
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := tx.Orgs().SetSettings(ctx, o.RealmID, o.ID, raw, s.Clock.Now()); err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	_, err = eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: EventRequireSSOAutoEnabled, Result: audit.ResultSuccess, RealmID: o.RealmID,
		OrgID: o.PublicID, Actor: audit.Actor{Type: "system"}, RequestID: requestID})
	return err
}

// everyoneUsesSSO は、o の active なメンバー全員が o の connection の有効な外部 ID を持つかを返す。
// 見る数が maxAutoRequireSSOScan を超えたら false（自動ではオンにしない）。
func (s *Service) everyoneUsesSSO(ctx context.Context, tx port.Tx, o port.Org) (bool, error) {
	cs, err := tx.Connections().ListByOwner(ctx, o.RealmID, o.ID)
	if err != nil {
		return false, err
	}
	sso, scanned := map[string]bool{}, 0
	for _, c := range cs {
		for after := ""; ; {
			ids, err := tx.Identities().ListActiveByConnection(ctx, o.RealmID, c.ID, after, 200)
			if err != nil {
				return false, err
			}
			for _, i := range ids {
				sso[i.UserID] = true
			}
			if scanned += len(ids); scanned > maxAutoRequireSSOScan {
				return false, nil
			}
			if len(ids) < 200 {
				break
			}
			after = ids[len(ids)-1].ID
		}
	}
	seen := 0
	for after := ""; ; {
		ms, err := tx.Memberships().ListByOrg(ctx, o.RealmID, o.ID, after, 200)
		if err != nil {
			return false, err
		}
		for _, m := range ms {
			if seen++; seen > maxAutoRequireSSOScan {
				return false, nil
			}
			if m.Status == port.MembershipActive && !sso[m.UserID] {
				return false, nil
			}
		}
		if len(ms) < 200 {
			return true, nil
		}
		after = ms[len(ms)-1].PublicID
	}
}
