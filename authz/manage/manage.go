// Package manage はロール・ロールの付与・Group の管理を行う（design.md 3.2、4.11、ADR 0064）。
//
// 管理の操作には、範囲ごとの管理の権限（realm は roles:manage・groups:manage、Org は org:roles・org:groups）に加え、
// 渡す IAM 自身の権限（role.IAM）をすべて自分がその範囲で持っていることを求める（持っていない権限を人に渡して、権限を
// 引き上げられないように）。連携先の権限は IAM の誰も持たないので、範囲の管理者が自由に渡せる。
// 変更は監査ログに残し、判定の材料のキャッシュを捨てる。
package manage

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/permcatalog"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/risk"
)

// 上限。
const (
	MaxNameLength  = 64
	MaxPermissions = 100
)

var (
	// ErrNotHeld は、渡そうとする権限を自分が持っていないこと。
	ErrNotHeld = errs.WithCode(errs.KindPermissionDenied, errs.CodePermissionDenied, "permission not held")
	// ErrInvalidName はロール・Group の名前の形が正しくない（組み込みの名前空間を含む）。
	ErrInvalidName = errs.WithCode(errs.KindInvalid, "invalid_name", "invalid name")
	// ErrInvalidPermission は権限の形が正しくないか、範囲で使えない。
	ErrInvalidPermission = errs.WithCode(errs.KindInvalid, "invalid_permission", "invalid permission")
	// ErrUnknownRole は付与できるロールが無い（組み込みの Org・システムのロールと、別の範囲の独自のロールを含む）。
	ErrUnknownRole = errs.WithCode(errs.KindInvalid, "unknown_role", "unknown role")
	// ErrInvalidPrincipal は付与・所属の主体が範囲に合わない。
	ErrInvalidPrincipal = errs.WithCode(errs.KindInvalid, "invalid_principal", "invalid principal")
	// ErrNotMember は Org の範囲の付与・Group の所属に、その Org の使える所属が無いこと。
	ErrNotMember = errs.WithCode(errs.KindFailedPrecondition, "not_member", "principal is not a member of the org")
	// ErrLastOwner は最後の realm:owner の付与を消そうとしたこと。
	ErrLastOwner = errs.WithCode(errs.KindFailedPrecondition, "last_owner", "last realm owner")
)

// Service は管理の操作を行う。
type Service struct {
	Checker *check.Checker
	Clock   clock.Clock
	// NestedGroups は Group のネスト（フィーチャー nested_groups。ADR 0079）。true なら Group を Group の所属にできる。
	NestedGroups bool
}

// Scope は操作の範囲。OrgID が空なら realm。
type Scope struct {
	RealmID     string
	OrgID       string // 内部 ID
	OrgPublicID string // 監査ログ用
}

// Actor は操作する主体。
type Actor struct {
	Principal check.Principal
	Audit     audit.Actor
	RequestID string
	// Context は操作する主体の認証の文脈（ADR 0084）。権限の検査は、この文脈で条件を満たす付与だけを数える。nil なら
	// 条件付きの付与は数えない。
	Context *check.AuthContext
}

// Target は付与・所属の主体（ユーザー・サービスアカウントは呼び出し側が authn で確かめて渡す）。
type Target struct {
	Principal check.Principal
	PublicID  string // 監査ログと応答用の公開 ID
}

func (s *Service) authorize(ctx context.Context, tx port.Tx, sc Scope, a Actor, realmPerm, orgPerm string, grants []string) error {
	return s.authorizeWith(ctx, tx, sc, a, realmPerm, orgPerm, grants, func(perms []string) (bool, error) {
		return s.Checker.Holds(ctx, tx, sc.RealmID, a.Principal, sc.OrgID, perms, a.Context)
	})
}

// authorizeUntil は、grants を until（nil なら無期限）まで渡す操作の authorize。渡す側も、そのときまで続く付与で持っていなければ
// ならない（ADR 0138）。
func (s *Service) authorizeUntil(ctx context.Context, tx port.Tx, sc Scope, a Actor, realmPerm, orgPerm string, grants []string, until *time.Time) error {
	return s.authorizeWith(ctx, tx, sc, a, realmPerm, orgPerm, grants, func(perms []string) (bool, error) {
		return s.Checker.HoldsUntil(ctx, tx, sc.RealmID, a.Principal, sc.OrgID, perms, a.Context, until)
	})
}

func (s *Service) authorizeWith(ctx context.Context, tx port.Tx, sc Scope, a Actor, realmPerm, orgPerm string, grants []string,
	holds func(perms []string) (bool, error)) error {
	perm := realmPerm
	if sc.OrgID != "" {
		perm = orgPerm
	}
	ok, err := s.Checker.CheckTx(ctx, tx, sc.RealmID, check.Request{Principal: a.Principal, Action: perm, OrgID: sc.OrgID, Context: a.Context})
	if err != nil {
		return err
	}
	if !ok {
		return errs.WithCode(errs.KindPermissionDenied, errs.CodePermissionDenied, "missing "+perm)
	}
	grants = slices.DeleteFunc(slices.Clone(grants), func(p string) bool { return !role.IAM(p) })
	if len(grants) == 0 {
		return nil
	}
	held, err := holds(grants)
	if err != nil {
		return err
	}
	if !held {
		return ErrNotHeld
	}
	return nil
}

func (s *Service) record(ctx context.Context, tx port.Tx, sc Scope, a Actor, typ string, details map[string]any) error {
	_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: sc.RealmID, OrgID: sc.OrgPublicID,
		Actor: a.Audit, RequestID: a.RequestID, Details: details})
	if err == nil {
		s.Checker.Invalidate(sc.RealmID)
	}
	return err
}

// NormalizeName は名前の前後の空白を除き、形を確かめる。組み込みの名前空間（realm:・org:・system:）は使えない。
func NormalizeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxNameLength || role.IsBuiltinName(name) ||
		strings.ContainsFunc(name, unicode.IsControl) {
		return "", ErrInvalidName
	}
	return name, nil
}

// NormalizePermissions は権限の形を確かめ、重複を除く（順は保つ）。Org の範囲では IAM 自身の realm の管理の権限は使えない。
func NormalizePermissions(perms []string, orgID string) ([]string, error) {
	if len(perms) > MaxPermissions {
		return nil, ErrInvalidPermission
	}
	out := make([]string, 0, len(perms))
	for _, p := range perms {
		if !role.ValidPermission(p) || (orgID != "" && role.RealmOnly(p)) {
			return nil, errs.WithCode(errs.KindInvalid, ErrInvalidPermission.(*errs.Error).Code, "invalid permission "+p)
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// ロール

// CreateRole は独自のロールを作る。
func (s *Service) CreateRole(ctx context.Context, tx port.Tx, sc Scope, a Actor, name string, perms []string) (port.Role, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return port.Role{}, err
	}
	if perms, err = NormalizePermissions(perms, sc.OrgID); err != nil {
		return port.Role{}, err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermRolesManage, role.PermOrgRoles, perms); err != nil {
		return port.Role{}, err
	}
	if err := permcatalog.Require(ctx, tx, sc.RealmID, perms); err != nil {
		return port.Role{}, err
	}
	now := s.Clock.Now()
	r := port.Role{ID: id.New(id.Role), PublicID: id.NewExternal(id.Role), RealmID: sc.RealmID, OrgID: sc.OrgID, Name: name,
		Permissions: perms, CreatedAt: now, UpdatedAt: now}
	if err := tx.Roles().Create(ctx, r); err != nil {
		return port.Role{}, err
	}
	return r, s.record(ctx, tx, sc, a, "role.created", map[string]any{"role_id": r.PublicID, "name": r.Name, "permissions": r.Permissions})
}

// UpdateRole は独自のロールの名前と権限を置き換える。今の権限も新しい権限も、すべて（期限の無い付与で）持っていなければならない。
func (s *Service) UpdateRole(ctx context.Context, tx port.Tx, sc Scope, a Actor, r port.Role, name string, perms []string) (port.Role, error) {
	if r.OrgID != sc.OrgID {
		return port.Role{}, errs.New(errs.KindNotFound, "role")
	}
	name, err := NormalizeName(name)
	if err != nil {
		return port.Role{}, err
	}
	if perms, err = NormalizePermissions(perms, sc.OrgID); err != nil {
		return port.Role{}, err
	}
	if err := s.authorizeUntil(ctx, tx, sc, a, role.PermRolesManage, role.PermOrgRoles, append(slices.Clone(r.Permissions), perms...), nil); err != nil {
		return port.Role{}, err
	}
	if err := permcatalog.Require(ctx, tx, sc.RealmID, perms); err != nil {
		return port.Role{}, err
	}
	before := r.Permissions
	r.Name, r.Permissions, r.UpdatedAt = name, perms, s.Clock.Now()
	if err := tx.Roles().Update(ctx, r); err != nil {
		return port.Role{}, err
	}
	return r, s.record(ctx, tx, sc, a, "role.updated", map[string]any{"role_id": r.PublicID, "name": r.Name, "permissions": r.Permissions,
		"previous_permissions": before})
}

// DeleteRole は独自のロールと、その付与を消す。
func (s *Service) DeleteRole(ctx context.Context, tx port.Tx, sc Scope, a Actor, r port.Role) error {
	if r.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "role")
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermRolesManage, role.PermOrgRoles, r.Permissions); err != nil {
		return err
	}
	bs, err := tx.RoleBindings().ListByRole(ctx, sc.RealmID, r.ID)
	if err != nil {
		return err
	}
	for _, b := range bs {
		if err := tx.RoleBindings().Delete(ctx, sc.RealmID, b.ID); err != nil {
			return err
		}
	}
	if err := tx.Roles().Delete(ctx, sc.RealmID, r.ID); err != nil {
		return err
	}
	return s.record(ctx, tx, sc, a, "role.deleted", map[string]any{"role_id": r.PublicID, "name": r.Name, "bindings_removed": len(bs)})
}

// ResolvedRole は付与に使うロール。
type ResolvedRole struct {
	Key         string // 付与の role（組み込みは名前、独自は内部 ID）
	Name        string // 組み込みは名前、独自は公開 ID（応答・監査ログ用）
	Permissions []string
}

// ResolveRole は ref（組み込みのロールの名前か、独自のロールの公開 ID）を、範囲で付与できるロールにする。
// 組み込みの運営者ロールは realm の範囲だけ。Org とシステムの組み込みのロールは付与できない（Org のロールは org_role から効く）。
func ResolveRole(ctx context.Context, tx port.Tx, sc Scope, ref string) (ResolvedRole, error) {
	if b, ok := role.Lookup(ref); ok {
		if b.Scope != role.ScopeRealm || sc.OrgID != "" {
			return ResolvedRole{}, ErrUnknownRole
		}
		return ResolvedRole{Key: b.Name, Name: b.Name, Permissions: b.Permissions}, nil
	}
	r, err := tx.Roles().GetByPublicID(ctx, sc.RealmID, ref)
	if errors.Is(err, errs.NotFound) || (err == nil && r.OrgID != "" && r.OrgID != sc.OrgID) {
		return ResolvedRole{}, ErrUnknownRole
	}
	if err != nil {
		return ResolvedRole{}, err
	}
	return ResolvedRole{Key: r.ID, Name: r.PublicID, Permissions: r.Permissions}, nil
}

// DisplayRole は付与の role を応答・監査ログの形（組み込みは名前、独自は公開 ID）にする。
func DisplayRole(ctx context.Context, tx port.Tx, realmID, key string) (string, error) {
	if _, ok := role.Lookup(key); ok {
		return key, nil
	}
	r, err := tx.Roles().Get(ctx, realmID, key)
	if err != nil {
		return "", err
	}
	return r.PublicID, nil
}

// requireMember は Org の範囲で、ユーザーとサービスアカウントにその Org の使える所属を求める。
func (s *Service) requireMember(ctx context.Context, tx port.Tx, sc Scope, p check.Principal) error {
	if sc.OrgID == "" || p.Type == port.PrincipalGroup {
		return nil
	}
	if s.Checker.Members == nil {
		return ErrNotMember
	}
	_, ok, err := s.Checker.Members.OrgRole(ctx, tx, sc.RealmID, p, sc.OrgID, s.Clock.Now())
	if err != nil {
		return err
	}
	if !ok {
		return ErrNotMember
	}
	return nil
}

// Bind はロールを付与する。res が空なら範囲全体。valid は付与の有効期間（ADR 0138）。
func (s *Service) Bind(ctx context.Context, tx port.Tx, sc Scope, a Actor, ref string, t Target, res check.Resource, cond *check.Condition, valid port.Period) (port.RoleBinding, error) {
	if err := validPeriod(valid, s.Clock.Now()); err != nil {
		return port.RoleBinding{}, err
	}
	r, err := ResolveRole(ctx, tx, sc, ref)
	if err != nil {
		return port.RoleBinding{}, err
	}
	var condJSON []byte
	if cond != nil {
		// 条件は保存の前に検査する（判定のときには検査しない。ADR 0084）。リスクの種類は realm の一覧で有効なものだけ。
		rows, err := tx.RiskTypes().List(ctx, sc.RealmID)
		if err != nil {
			return port.RoleBinding{}, err
		}
		if err := cond.Validate(risk.CatalogOf(rows).Enabled); err != nil {
			return port.RoleBinding{}, err
		}
		if condJSON, err = json.Marshal(cond); err != nil {
			return port.RoleBinding{}, err
		}
	}
	if (res.Type == "") != (res.ID == "") || res.Type == check.ResourceOrg {
		return port.RoleBinding{}, errs.WithCode(errs.KindInvalid, "invalid_resource", "invalid resource")
	}
	if t.Principal.Type == port.PrincipalGroup {
		g, err := tx.Groups().Get(ctx, sc.RealmID, t.Principal.ID)
		if err != nil {
			return port.RoleBinding{}, err
		}
		// Group と付与の範囲は揃える。Org の範囲から realm の Group に付与すると、realm の範囲から管理できなくなる。
		if g.OrgID != sc.OrgID {
			return port.RoleBinding{}, ErrInvalidPrincipal
		}
	}
	if err := s.requireMember(ctx, tx, sc, t.Principal); err != nil {
		return port.RoleBinding{}, err
	}
	if err := s.authorizeUntil(ctx, tx, sc, a, role.PermRolesManage, role.PermOrgRoles, r.Permissions, valid.Until); err != nil {
		return port.RoleBinding{}, err
	}
	b := port.RoleBinding{ID: id.New(id.RoleBinding), PublicID: id.NewExternal(id.RoleBinding), RealmID: sc.RealmID, Role: r.Key,
		PrincipalType: t.Principal.Type, PrincipalID: t.Principal.ID, OrgID: sc.OrgID, ResourceType: res.Type, ResourceID: res.ID,
		Condition: condJSON, Valid: valid, CreatedAt: s.Clock.Now()}
	if err := s.clearExpiredBinding(ctx, tx, sc, b); err != nil {
		return port.RoleBinding{}, err
	}
	if err := tx.RoleBindings().Create(ctx, b); err != nil {
		return port.RoleBinding{}, err
	}
	if err := eventlog.ScheduleBindingExpiry(ctx, tx, s.Clock, b); err != nil {
		return port.RoleBinding{}, err
	}
	details := map[string]any{"binding_id": b.PublicID, "role": r.Name, "principal_type": string(t.Principal.Type), "principal_id": t.PublicID}
	if res.Type != "" {
		details["resource_type"], details["resource_id"] = res.Type, res.ID
	}
	if cond != nil {
		details["condition"] = cond
	}
	periodDetails(details, valid)
	return b, s.record(ctx, tx, sc, a, "role.granted", details)
}

// Unbind は付与を消す。消す付与のロールの権限をすべて持っていなければならない。最後の realm:owner は消せない。
func (s *Service) Unbind(ctx context.Context, tx port.Tx, sc Scope, a Actor, b port.RoleBinding, principalPublicID string) error {
	if b.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "role binding")
	}
	perms, err := bindingPermissions(ctx, tx, b)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermRolesManage, role.PermOrgRoles, perms); err != nil {
		return err
	}
	if b.Role == role.RealmOwner && b.ResourceType == "" && b.OrgID == "" && b.PrincipalType == port.PrincipalUser && standing(b, s.Clock.Now()) {
		others, err := otherOwners(ctx, tx, sc.RealmID, b.PrincipalID, s.Clock.Now())
		if err != nil {
			return err
		}
		if others == 0 {
			return ErrLastOwner
		}
	}
	return s.unbind(ctx, tx, sc, a, b, principalPublicID, nil)
}

// unbind は付与を消して role.revoked を残す（権限は呼び出し側が確かめる）。extra は監査ログの詳細に足す。
func (s *Service) unbind(ctx context.Context, tx port.Tx, sc Scope, a Actor, b port.RoleBinding, principalPublicID string, extra map[string]any) error {
	if err := tx.RoleBindings().Delete(ctx, sc.RealmID, b.ID); err != nil {
		return err
	}
	name, err := DisplayRole(ctx, tx, sc.RealmID, b.Role)
	if errors.Is(err, errs.NotFound) {
		name, err = "", nil
	}
	if err != nil {
		return err
	}
	details := map[string]any{"binding_id": b.PublicID, "role": name, "principal_type": string(b.PrincipalType), "principal_id": principalPublicID}
	maps.Copy(details, extra)
	return s.record(ctx, tx, sc, a, "role.revoked", details)
}

// ---------------------------------------------------------------------------
// Group

// CreateGroup は Group を作る。
func (s *Service) CreateGroup(ctx context.Context, tx port.Tx, sc Scope, a Actor, name string) (port.Group, error) {
	name, err := NormalizeName(name)
	if err != nil {
		return port.Group{}, err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, nil); err != nil {
		return port.Group{}, err
	}
	now := s.Clock.Now()
	g := port.Group{ID: id.New(id.Group), PublicID: id.NewExternal(id.Group), RealmID: sc.RealmID, OrgID: sc.OrgID, Name: name, CreatedAt: now, UpdatedAt: now}
	if err := tx.Groups().Create(ctx, g); err != nil {
		return port.Group{}, err
	}
	return g, s.record(ctx, tx, sc, a, "group.created", map[string]any{"group_id": g.PublicID, "name": g.Name})
}

// RenameGroup は Group の名前を変える。
func (s *Service) RenameGroup(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group, name string) (port.Group, error) {
	if g.OrgID != sc.OrgID {
		return port.Group{}, errs.New(errs.KindNotFound, "group")
	}
	name, err := NormalizeName(name)
	if err != nil {
		return port.Group{}, err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, nil); err != nil {
		return port.Group{}, err
	}
	g.Name, g.UpdatedAt = name, s.Clock.Now()
	if err := tx.Groups().Rename(ctx, sc.RealmID, g.ID, g.Name, g.UpdatedAt); err != nil {
		return port.Group{}, err
	}
	return g, s.record(ctx, tx, sc, a, "group.renamed", map[string]any{"group_id": g.PublicID, "name": g.Name})
}

// groupPermissions は Group に付与されたロールの権限（範囲全体のもの）。Group を消す・人を入れるには、それを持っていなければならない。
func groupPermissions(ctx context.Context, tx port.Tx, realmID string, g port.Group) ([]port.RoleBinding, []string, error) {
	bs, err := tx.RoleBindings().ListByPrincipal(ctx, realmID, port.PrincipalGroup, g.ID)
	if err != nil {
		return nil, nil, err
	}
	var perms []string
	for _, b := range bs {
		if bi, ok := role.Lookup(b.Role); ok {
			perms = append(perms, bi.Permissions...)
		} else if r, err := tx.Roles().Get(ctx, realmID, b.Role); err == nil {
			perms = append(perms, r.Permissions...)
		} else if !errors.Is(err, errs.NotFound) {
			return nil, nil, err
		}
	}
	return bs, perms, nil
}

// effectiveGroupPermissions は g の付与の権限に、ネストが有効なら g を含む Group（祖先）の付与の権限を足す。
// g に入った主体は祖先の付与も受けるので、g に入れるにはそれもすべて持っていなければならない（ADR 0079）。
func (s *Service) effectiveGroupPermissions(ctx context.Context, tx port.Tx, realmID string, g port.Group) ([]string, error) {
	_, perms, err := groupPermissions(ctx, tx, realmID, g)
	if err != nil || !s.NestedGroups {
		return perms, err
	}
	up, err := tx.Groups().Ancestors(ctx, realmID, g.ID)
	if err != nil {
		return nil, err
	}
	for _, l := range up {
		anc, err := tx.Groups().Get(ctx, realmID, l.GroupID)
		if err != nil {
			return nil, err
		}
		_, p, err := groupPermissions(ctx, tx, realmID, anc)
		if err != nil {
			return nil, err
		}
		perms = append(perms, p...)
	}
	return perms, nil
}

// DeleteGroup は Group と、その所属と付与を消す。
func (s *Service) DeleteGroup(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group) error {
	if g.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "group")
	}
	bs, perms, err := groupPermissions(ctx, tx, sc.RealmID, g)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, perms); err != nil {
		return err
	}
	for _, b := range bs {
		if err := tx.RoleBindings().Delete(ctx, sc.RealmID, b.ID); err != nil {
			return err
		}
	}
	down, err := subtree(ctx, tx, sc.RealmID, g.ID)
	if err != nil {
		return err
	}
	if err := tx.Groups().Delete(ctx, sc.RealmID, g.ID); err != nil {
		return err
	}
	// 連携先を使える相手からも外す（連携先の絞り込みは残る。ADR 0149）。
	if _, err := tx.AppAccess().DeleteSubject(ctx, sc.RealmID, port.AppSubject{Type: port.AppSubjectGroup, ID: g.ID}); err != nil {
		return err
	}
	// SCIM の対応も外す（ADR 0137）。
	if sc.OrgID != "" {
		if err := tx.SCIMResources().Delete(ctx, sc.RealmID, sc.OrgID, port.SCIMGroup, g.ID); err != nil && !errors.Is(err, errs.NotFound) {
			return err
		}
	}
	// 含まれていた Group の閉包を計算し直す（g と、g を通じた祖先が外れる）。
	if err := rebuild(ctx, tx, sc.RealmID, down[1:]); err != nil {
		return err
	}
	return s.record(ctx, tx, sc, a, "group.deleted", map[string]any{"group_id": g.PublicID, "name": g.Name, "bindings_removed": len(bs)})
}

// AddMember は Group に主体を入れる（ユーザーかサービスアカウント。Org の Group には、その Org の使える所属が要る。
// Group のネストが有効なら、同じ範囲の Group も入れられる）。Group と、それを含む Group に付与されたロールの権限を
// すべて持っていなければならない。valid は所属の有効期間（ADR 0138）。Group の所属には付けられない。
func (s *Service) AddMember(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group, t Target, valid port.Period) error {
	if g.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "group")
	}
	if err := validPeriod(valid, s.Clock.Now()); err != nil {
		return err
	}
	switch t.Principal.Type {
	case port.PrincipalUser, port.PrincipalServiceAccount:
	case port.PrincipalGroup:
		if !s.NestedGroups {
			return ErrInvalidPrincipal
		}
		if valid != (port.Period{}) {
			return ErrInvalidValidity
		}
		child, err := tx.Groups().Get(ctx, sc.RealmID, t.Principal.ID)
		if errors.Is(err, errs.NotFound) {
			return ErrInvalidPrincipal
		}
		if err != nil {
			return err
		}
		if err := checkNesting(ctx, tx, sc.RealmID, g, child); err != nil {
			return err
		}
	default:
		return ErrInvalidPrincipal
	}
	if err := s.requireMember(ctx, tx, sc, t.Principal); err != nil {
		return err
	}
	perms, err := s.effectiveGroupPermissions(ctx, tx, sc.RealmID, g)
	if err != nil {
		return err
	}
	if err := s.authorizeUntil(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, perms, valid.Until); err != nil {
		return err
	}
	if err := s.clearExpiredMember(ctx, tx, sc, g, t); err != nil {
		return err
	}
	if err := tx.Groups().AddMember(ctx, sc.RealmID, port.GroupMember{GroupID: g.ID, MemberType: t.Principal.Type, MemberID: t.Principal.ID,
		Valid: valid, CreatedAt: s.Clock.Now()}); err != nil {
		return err
	}
	if err := eventlog.ScheduleMemberExpiry(ctx, tx, s.Clock, g, t.Principal.Type, t.PublicID, valid.Until); err != nil {
		return err
	}
	if err := s.rebuildMember(ctx, tx, sc.RealmID, t); err != nil {
		return err
	}
	details := map[string]any{"group_id": g.PublicID, "member_type": string(t.Principal.Type), "member_id": t.PublicID}
	periodDetails(details, valid)
	return s.record(ctx, tx, sc, a, "group.member_added", details)
}

// RemoveMember は Group から主体を外す。
func (s *Service) RemoveMember(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group, t Target) error {
	if g.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "group")
	}
	perms, err := s.effectiveGroupPermissions(ctx, tx, sc.RealmID, g)
	if err != nil {
		return err
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, perms); err != nil {
		return err
	}
	return s.removeMember(ctx, tx, sc, a, g, t, nil)
}

// RemoveProvisionedMember は、外のディレクトリが正になる所属（SCIM。ADR 0137）を外す。元の側で外れた人に権限が残らないように、
// Group から効く権限を持っていることは求めない。
func (s *Service) RemoveProvisionedMember(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group, t Target) error {
	if g.OrgID != sc.OrgID {
		return errs.New(errs.KindNotFound, "group")
	}
	if err := s.authorize(ctx, tx, sc, a, role.PermGroupsManage, role.PermOrgGroups, nil); err != nil {
		return err
	}
	return s.removeMember(ctx, tx, sc, a, g, t, nil)
}

// removeMember は所属を外して group.member_removed を残す（権限は呼び出し側が確かめる）。extra は監査ログの詳細に足す。
func (s *Service) removeMember(ctx context.Context, tx port.Tx, sc Scope, a Actor, g port.Group, t Target, extra map[string]any) error {
	if err := tx.Groups().RemoveMember(ctx, sc.RealmID, g.ID, t.Principal.Type, t.Principal.ID); err != nil {
		return err
	}
	if err := s.rebuildMember(ctx, tx, sc.RealmID, t); err != nil {
		return err
	}
	details := map[string]any{"group_id": g.PublicID, "member_type": string(t.Principal.Type), "member_id": t.PublicID}
	maps.Copy(details, extra)
	return s.record(ctx, tx, sc, a, "group.member_removed", details)
}

// rebuildMember は所属を変えた主体が Group なら、それと子孫の閉包を計算し直す。
func (s *Service) rebuildMember(ctx context.Context, tx port.Tx, realmID string, t Target) error {
	if t.Principal.Type != port.PrincipalGroup {
		return nil
	}
	ids, err := subtree(ctx, tx, realmID, t.Principal.ID)
	if err != nil {
		return err
	}
	return rebuild(ctx, tx, realmID, ids)
}

// otherOwners は userID 以外で、realm 全体の realm:owner を期限なしで直接持ち、使えるユーザーの数を返す（Group 経由は数えない）。
// 削除済み・削除の予約中、now に有効期間の外、停止中か停止の予約があるユーザーは realm を管理できない（なくなる）ので数えない。
func otherOwners(ctx context.Context, tx port.Tx, realmID, userID string, now time.Time) (int, error) {
	bs, err := tx.RoleBindings().ListByRole(ctx, realmID, role.RealmOwner)
	if err != nil {
		return 0, err
	}
	seen := map[string]bool{}
	n := 0
	for _, b := range bs {
		if b.OrgID != "" || b.ResourceType != "" || b.PrincipalType != port.PrincipalUser || b.PrincipalID == userID || seen[b.PrincipalID] ||
			!standing(b, now) {
			continue
		}
		seen[b.PrincipalID] = true
		u, err := tx.Users().Get(ctx, realmID, b.PrincipalID)
		if errors.Is(err, errs.NotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if u.Status != port.UserActive || u.DeletionScheduledAt != nil {
			continue
		}
		ok, err := usableAt(ctx, tx, u, now)
		if err != nil {
			return 0, err
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// usableAt はユーザーが now に有効期間の内で、停止中でも停止の予約もないかを返す（時刻の規則は account/state の Check と同じ。authz は
// authn・account を import しない。ADR 0129）。予約も見るのは、owner を順に予約で止めると、始まったときに誰も残らないため。
func usableAt(ctx context.Context, tx port.Tx, u port.User, now time.Time) (bool, error) {
	if (u.ValidFrom != nil && now.Before(*u.ValidFrom)) || (u.ValidUntil != nil && !now.Before(*u.ValidUntil)) {
		return false, nil
	}
	ss, err := tx.Suspensions().ListByTarget(ctx, u.RealmID, port.SuspensionTargetUser, u.ID)
	if err != nil {
		return false, err
	}
	for _, sp := range ss {
		end := sp.EndsAt
		if sp.LiftedAt != nil && (end == nil || sp.LiftedAt.Before(*end)) {
			end = sp.LiftedAt
		}
		if end == nil || end.After(now) {
			return false, nil
		}
	}
	return true, nil
}

// IsLastOwner はユーザーが realm 全体の realm:owner を期限なしで持ち、ほかに使える realm:owner がいないかを返す。
// 消すと realm を管理できる人がいなくなる。
func IsLastOwner(ctx context.Context, tx port.Tx, realmID, userID string, now time.Time) (bool, error) {
	bs, err := tx.RoleBindings().ListByPrincipal(ctx, realmID, port.PrincipalUser, userID)
	if err != nil {
		return false, err
	}
	owner := false
	for _, b := range bs {
		if b.Role == role.RealmOwner && b.OrgID == "" && b.ResourceType == "" && standing(b, now) {
			owner = true
		}
	}
	if !owner {
		return false, nil
	}
	others, err := otherOwners(ctx, tx, realmID, userID, now)
	return others == 0, err
}
