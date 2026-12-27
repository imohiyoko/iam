package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/imohiyoko/iam/adapters/storage/sqlite/db"
	"github.com/imohiyoko/iam/shared/port"
)

// 認可側（design.md 3.2、ADR 0064）。

func (p *times) period(from, until sql.NullString) port.Period {
	return port.Period{From: p.null(from), Until: p.null(until)}
}

type roleBindings struct{ q *db.Queries }

func toRoleBinding(r db.AuthzRoleBinding) (port.RoleBinding, error) {
	var p times
	b := port.RoleBinding{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, Role: r.Role, PrincipalType: port.PrincipalType(r.PrincipalType),
		PrincipalID: r.PrincipalID, OrgID: r.OrgID, ResourceType: r.ResourceType, ResourceID: r.ResourceID, CreatedAt: p.at(r.CreatedAt), Condition: emptyNil(r.Condition),
		Valid: p.period(r.ValidFrom, r.ValidUntil)}
	return b, p.err
}

func (r roleBindings) Create(ctx context.Context, b port.RoleBinding) error {
	return mapErr(r.q.CreateRoleBinding(ctx, db.CreateRoleBindingParams{ID: b.ID, PublicID: b.PublicID, RealmID: b.RealmID, Role: b.Role,
		PrincipalType: string(b.PrincipalType), PrincipalID: b.PrincipalID, OrgID: b.OrgID, ResourceType: b.ResourceType,
		ResourceID: b.ResourceID, CreatedAt: formatTime(b.CreatedAt), Condition: nonNil(b.Condition),
		ValidFrom: nullTime(b.Valid.From), ValidUntil: nullTime(b.Valid.Until)}))
}

func (r roleBindings) GetByPublicID(ctx context.Context, realmID, publicID string) (port.RoleBinding, error) {
	row, err := r.q.GetRoleBindingByPublicID(ctx, db.GetRoleBindingByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toRoleBinding)
}

func (r roleBindings) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteRoleBinding(ctx, db.DeleteRoleBindingParams{RealmID: realmID, ID: id})
	return affected(n, err, "role binding")
}

func (r roleBindings) ListByPrincipal(ctx context.Context, realmID string, t port.PrincipalType, principalID string) ([]port.RoleBinding, error) {
	rs, err := r.q.ListRoleBindingsByPrincipal(ctx, db.ListRoleBindingsByPrincipalParams{RealmID: realmID, PrincipalType: string(t), PrincipalID: principalID})
	return rows(rs, err, toRoleBinding)
}

func (r roleBindings) ListByRole(ctx context.Context, realmID, role string) ([]port.RoleBinding, error) {
	rs, err := r.q.ListRoleBindingsByRole(ctx, db.ListRoleBindingsByRoleParams{RealmID: realmID, Role: role})
	return rows(rs, err, toRoleBinding)
}

func (r roleBindings) ListByOrg(ctx context.Context, realmID, orgID string) ([]port.RoleBinding, error) {
	rs, err := r.q.ListRoleBindingsByOrg(ctx, db.ListRoleBindingsByOrgParams{RealmID: realmID, OrgID: orgID})
	return rows(rs, err, toRoleBinding)
}

func (r roleBindings) ListConditional(ctx context.Context, realmID string) ([]port.RoleBinding, error) {
	rs, err := r.q.ListConditionalRoleBindings(ctx, realmID)
	return rows(rs, err, toRoleBinding)
}

// ListEffective は1つのクエリで、直接の付与と所属する Group（nested なら、それを含む Group も）の付与を、Group の Org と
// 独自のロールの中身とともに集める。
func (r roleBindings) ListEffective(ctx context.Context, realmID string, t port.PrincipalType, principalID string, nested bool) ([]port.EffectiveBinding, error) {
	if nested {
		rs, err := r.q.ListEffectiveRoleBindingsNested(ctx, db.ListEffectiveRoleBindingsNestedParams{RealmID: realmID, PrincipalType: string(t),
			PrincipalID: principalID})
		return rows(rs, err, func(x db.ListEffectiveRoleBindingsNestedRow) (port.EffectiveBinding, error) {
			return toEffective(db.ListEffectiveRoleBindingsRow(x))
		})
	}
	rs, err := r.q.ListEffectiveRoleBindings(ctx, db.ListEffectiveRoleBindingsParams{RealmID: realmID, PrincipalType: string(t), PrincipalID: principalID})
	return rows(rs, err, toEffective)
}

func toEffective(x db.ListEffectiveRoleBindingsRow) (port.EffectiveBinding, error) {
	b, err := toRoleBinding(db.AuthzRoleBinding{ID: x.ID, PublicID: x.PublicID, RealmID: x.RealmID, Role: x.Role, PrincipalType: x.PrincipalType,
		PrincipalID: x.PrincipalID, OrgID: x.OrgID, ResourceType: x.ResourceType, ResourceID: x.ResourceID, CreatedAt: x.CreatedAt, Condition: x.Condition,
		ValidFrom: x.ValidFrom, ValidUntil: x.ValidUntil})
	if err != nil {
		return port.EffectiveBinding{}, err
	}
	var p times
	b.Valid = b.Valid.Intersect(p.period(x.MemberFrom, x.MemberUntil))
	if p.err != nil {
		return port.EffectiveBinding{}, p.err
	}
	e := port.EffectiveBinding{RoleBinding: b}
	if x.PrincipalType == string(port.PrincipalGroup) {
		e.GroupOrgID = x.GroupOrgID
	}
	if x.CustomPublicID.Valid {
		c, err := toRole(db.AuthzRole{ID: x.Role, PublicID: x.CustomPublicID.String, RealmID: x.RealmID, OrgID: x.CustomOrgID.String,
			Name: x.CustomName.String, Permissions: x.CustomPermissions.String, CreatedAt: x.CustomCreatedAt.String, UpdatedAt: x.CustomUpdatedAt.String})
		if err != nil {
			return port.EffectiveBinding{}, err
		}
		e.Custom = &c
	}
	return e, nil
}

// ---------------------------------------------------------------------------

type roles struct{ q *db.Queries }

func toRole(r db.AuthzRole) (port.Role, error) {
	var p times
	x := port.Role{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, OrgID: r.OrgID, Name: r.Name,
		CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	if p.err != nil {
		return port.Role{}, p.err
	}
	return x, json.Unmarshal([]byte(r.Permissions), &x.Permissions)
}

func permissionsJSON(ps []string) (string, error) {
	if ps == nil {
		ps = []string{}
	}
	b, err := json.Marshal(ps)
	return string(b), err
}

func (r roles) Create(ctx context.Context, x port.Role) error {
	ps, err := permissionsJSON(x.Permissions)
	if err != nil {
		return err
	}
	return mapErr(r.q.CreateRole(ctx, db.CreateRoleParams{ID: x.ID, PublicID: x.PublicID, RealmID: x.RealmID, OrgID: x.OrgID, Name: x.Name,
		Permissions: ps, CreatedAt: formatTime(x.CreatedAt), UpdatedAt: formatTime(x.UpdatedAt)}))
}

func (r roles) Get(ctx context.Context, realmID, id string) (port.Role, error) {
	row, err := r.q.GetRole(ctx, db.GetRoleParams{RealmID: realmID, ID: id})
	return one(row, err, toRole)
}

func (r roles) GetByPublicID(ctx context.Context, realmID, publicID string) (port.Role, error) {
	row, err := r.q.GetRoleByPublicID(ctx, db.GetRoleByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toRole)
}

func (r roles) ListByOrg(ctx context.Context, realmID, orgID string) ([]port.Role, error) {
	rs, err := r.q.ListRolesByOrg(ctx, db.ListRolesByOrgParams{RealmID: realmID, OrgID: orgID})
	return rows(rs, err, toRole)
}

func (r roles) Update(ctx context.Context, x port.Role) error {
	ps, err := permissionsJSON(x.Permissions)
	if err != nil {
		return err
	}
	n, err := r.q.UpdateRole(ctx, db.UpdateRoleParams{Name: x.Name, Permissions: ps, UpdatedAt: formatTime(x.UpdatedAt), RealmID: x.RealmID, ID: x.ID})
	return affected(n, err, "role")
}

func (r roles) Delete(ctx context.Context, realmID, id string) error {
	n, err := r.q.DeleteRole(ctx, db.DeleteRoleParams{RealmID: realmID, ID: id})
	return affected(n, err, "role")
}

// ---------------------------------------------------------------------------

type groups struct{ q *db.Queries }

func toGroup(r db.AuthzGroup) (port.Group, error) {
	var p times
	g := port.Group{ID: r.ID, PublicID: r.PublicID, RealmID: r.RealmID, OrgID: r.OrgID, Name: r.Name, CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	return g, p.err
}

func toGroupMember(r db.AuthzGroupMember) (port.GroupMember, error) {
	var p times
	m := port.GroupMember{GroupID: r.GroupID, MemberType: port.PrincipalType(r.MemberType), MemberID: r.MemberID, CreatedAt: p.at(r.CreatedAt),
		Valid: p.period(r.ValidFrom, r.ValidUntil)}
	return m, p.err
}

func (r groups) Create(ctx context.Context, g port.Group) error {
	return mapErr(r.q.CreateGroup(ctx, db.CreateGroupParams{ID: g.ID, PublicID: g.PublicID, RealmID: g.RealmID, OrgID: g.OrgID, Name: g.Name,
		CreatedAt: formatTime(g.CreatedAt), UpdatedAt: formatTime(g.UpdatedAt)}))
}

func (r groups) Get(ctx context.Context, realmID, id string) (port.Group, error) {
	row, err := r.q.GetGroup(ctx, db.GetGroupParams{RealmID: realmID, ID: id})
	return one(row, err, toGroup)
}

func (r groups) GetByPublicID(ctx context.Context, realmID, publicID string) (port.Group, error) {
	row, err := r.q.GetGroupByPublicID(ctx, db.GetGroupByPublicIDParams{RealmID: realmID, PublicID: publicID})
	return one(row, err, toGroup)
}

func (r groups) ListByOrg(ctx context.Context, realmID, orgID string) ([]port.Group, error) {
	rs, err := r.q.ListGroupsByOrg(ctx, db.ListGroupsByOrgParams{RealmID: realmID, OrgID: orgID})
	return rows(rs, err, toGroup)
}

func (r groups) Rename(ctx context.Context, realmID, id, name string, updatedAt time.Time) error {
	n, err := r.q.RenameGroup(ctx, db.RenameGroupParams{Name: name, UpdatedAt: formatTime(updatedAt), RealmID: realmID, ID: id})
	return affected(n, err, "group")
}

func (r groups) Delete(ctx context.Context, realmID, id string) error {
	if _, err := r.Get(ctx, realmID, id); err != nil {
		return err
	}
	if err := r.q.DeleteGroupMembers(ctx, id); err != nil {
		return mapErr(err)
	}
	if err := r.q.DeleteGroupMemberships(ctx, id); err != nil {
		return mapErr(err)
	}
	if err := r.q.DeleteGroupClosure(ctx, db.DeleteGroupClosureParams{RealmID: realmID, GroupID: id}); err != nil {
		return mapErr(err)
	}
	n, err := r.q.DeleteGroup(ctx, db.DeleteGroupParams{RealmID: realmID, ID: id})
	return affected(n, err, "group")
}

func (r groups) AddMember(ctx context.Context, realmID string, m port.GroupMember) error {
	if _, err := r.Get(ctx, realmID, m.GroupID); err != nil {
		return err
	}
	return mapErr(r.q.AddGroupMember(ctx, db.AddGroupMemberParams{GroupID: m.GroupID, MemberType: string(m.MemberType), MemberID: m.MemberID,
		CreatedAt: formatTime(m.CreatedAt), ValidFrom: nullTime(m.Valid.From), ValidUntil: nullTime(m.Valid.Until)}))
}

func (r groups) RemoveMember(ctx context.Context, realmID, groupID string, t port.PrincipalType, memberID string) error {
	if _, err := r.Get(ctx, realmID, groupID); err != nil {
		return err
	}
	n, err := r.q.RemoveGroupMember(ctx, db.RemoveGroupMemberParams{GroupID: groupID, MemberType: string(t), MemberID: memberID})
	return affected(n, err, "group member")
}

func (r groups) ListMembers(ctx context.Context, realmID, groupID string) ([]port.GroupMember, error) {
	if _, err := r.Get(ctx, realmID, groupID); err != nil {
		return nil, err
	}
	rs, err := r.q.ListGroupMembers(ctx, groupID)
	return rows(rs, err, toGroupMember)
}

func (r groups) ListByMember(ctx context.Context, realmID string, t port.PrincipalType, memberID string) ([]port.MemberGroup, error) {
	rs, err := r.q.ListGroupsByMember(ctx, db.ListGroupsByMemberParams{RealmID: realmID, MemberType: string(t), MemberID: memberID})
	return rows(rs, err, func(x db.ListGroupsByMemberRow) (port.MemberGroup, error) {
		g, err := toGroup(db.AuthzGroup{ID: x.ID, PublicID: x.PublicID, RealmID: x.RealmID, OrgID: x.OrgID, Name: x.Name, CreatedAt: x.CreatedAt,
			UpdatedAt: x.UpdatedAt})
		if err != nil {
			return port.MemberGroup{}, err
		}
		var p times
		m := port.MemberGroup{Group: g, Valid: p.period(x.ValidFrom, x.ValidUntil)}
		return m, p.err
	})
}

func (r groups) Ancestors(ctx context.Context, realmID, groupID string) ([]port.GroupLink, error) {
	rs, err := r.q.ListGroupAncestors(ctx, db.ListGroupAncestorsParams{RealmID: realmID, GroupID: groupID})
	return rows(rs, err, func(x db.ListGroupAncestorsRow) (port.GroupLink, error) {
		return port.GroupLink{GroupID: x.AncestorID, Depth: int(x.Depth)}, nil
	})
}

func (r groups) Descendants(ctx context.Context, realmID, groupID string) ([]port.GroupLink, error) {
	rs, err := r.q.ListGroupDescendants(ctx, db.ListGroupDescendantsParams{RealmID: realmID, AncestorID: groupID})
	return rows(rs, err, func(x db.ListGroupDescendantsRow) (port.GroupLink, error) {
		return port.GroupLink{GroupID: x.GroupID, Depth: int(x.Depth)}, nil
	})
}

func (r groups) SetAncestors(ctx context.Context, realmID, groupID string, ancestors []port.GroupLink) error {
	if err := r.q.DeleteGroupAncestors(ctx, db.DeleteGroupAncestorsParams{RealmID: realmID, GroupID: groupID}); err != nil {
		return mapErr(err)
	}
	for _, a := range ancestors {
		if err := r.q.InsertGroupAncestor(ctx, db.InsertGroupAncestorParams{RealmID: realmID, GroupID: groupID, AncestorID: a.GroupID,
			Depth: int64(a.Depth)}); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

func (r groups) CountNested(ctx context.Context) (int, error) {
	m, err := r.q.CountNestedGroupMembers(ctx)
	if err != nil {
		return 0, mapErr(err)
	}
	c, err := r.q.CountGroupClosure(ctx)
	return int(m + c), mapErr(err)
}

func (r groups) PurgeNested(ctx context.Context, limit int) (int, error) {
	c, err := r.q.PurgeGroupClosure(ctx, int64(limit))
	if err != nil || int(c) >= limit {
		return int(c), mapErr(err)
	}
	m, err := r.q.PurgeNestedGroupMembers(ctx, int64(limit)-c)
	return int(c + m), mapErr(err)
}

// ---------------------------------------------------------------------------
// リスクの種類（ADR 0084）

type riskTypes struct{ q *db.Queries }

func toRiskType(r db.AuthzRiskType) (port.RiskType, error) {
	var p times
	t := port.RiskType{RealmID: r.RealmID, Name: r.Name, Enabled: r.Enabled != 0, BandMedium: int(r.BandMedium), BandHigh: int(r.BandHigh),
		CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	return t, p.err
}

func (r riskTypes) List(ctx context.Context, realmID string) ([]port.RiskType, error) {
	rs, err := r.q.ListRiskTypes(ctx, realmID)
	return rows(rs, err, toRiskType)
}

func (r riskTypes) Put(ctx context.Context, t port.RiskType) error {
	return mapErr(r.q.PutRiskType(ctx, db.PutRiskTypeParams{RealmID: t.RealmID, Name: t.Name, Enabled: boolInt(t.Enabled), BandMedium: int64(t.BandMedium),
		BandHigh: int64(t.BandHigh), CreatedAt: formatTime(t.CreatedAt), UpdatedAt: formatTime(t.UpdatedAt)}))
}

// ---------------------------------------------------------------------------
// 操作の名前空間ごとの設定（ADR 0084）

type actionNamespaces struct{ q *db.Queries }

func toActionNamespace(r db.AuthzActionNamespace) (port.ActionNamespace, error) {
	var p times
	n := port.ActionNamespace{RealmID: r.RealmID, Name: r.Name, Settings: r.Settings, CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	return n, p.err
}

func (r actionNamespaces) Get(ctx context.Context, realmID, name string) (port.ActionNamespace, error) {
	row, err := r.q.GetActionNamespace(ctx, db.GetActionNamespaceParams{RealmID: realmID, Name: name})
	if err != nil {
		return port.ActionNamespace{}, mapErr(err)
	}
	return toActionNamespace(row)
}

func (r actionNamespaces) List(ctx context.Context, realmID string) ([]port.ActionNamespace, error) {
	rs, err := r.q.ListActionNamespaces(ctx, realmID)
	return rows(rs, err, toActionNamespace)
}

func (r actionNamespaces) Put(ctx context.Context, n port.ActionNamespace) error {
	return mapErr(r.q.PutActionNamespace(ctx, db.PutActionNamespaceParams{RealmID: n.RealmID, Name: n.Name, Settings: nonNil(n.Settings),
		CreatedAt: formatTime(n.CreatedAt), UpdatedAt: formatTime(n.UpdatedAt)}))
}

// ---------------------------------------------------------------------------
// 連携先の権限のカタログ（ADR 0121）

type permissionCatalogs struct{ q *db.Queries }

func toPermissionCatalog(r db.AuthzPermissionCatalog) (port.PermissionCatalog, error) {
	var p times
	c := port.PermissionCatalog{RealmID: r.RealmID, Prefix: r.Prefix, DisplayName: r.DisplayName, CreatedAt: p.at(r.CreatedAt), UpdatedAt: p.at(r.UpdatedAt)}
	if err := json.Unmarshal(r.Permissions, &c.Permissions); err != nil {
		return port.PermissionCatalog{}, err
	}
	return c, p.err
}

func catalogPermissions(c port.PermissionCatalog) ([]byte, error) {
	if c.Permissions == nil {
		return []byte("[]"), nil
	}
	return json.Marshal(c.Permissions)
}

func (r permissionCatalogs) Get(ctx context.Context, realmID, prefix string) (port.PermissionCatalog, error) {
	row, err := r.q.GetPermissionCatalog(ctx, db.GetPermissionCatalogParams{RealmID: realmID, Prefix: prefix})
	if err != nil {
		return port.PermissionCatalog{}, mapErr(err)
	}
	return toPermissionCatalog(row)
}

func (r permissionCatalogs) List(ctx context.Context, realmID string) ([]port.PermissionCatalog, error) {
	rs, err := r.q.ListPermissionCatalogs(ctx, realmID)
	return rows(rs, err, toPermissionCatalog)
}

func (r permissionCatalogs) Create(ctx context.Context, c port.PermissionCatalog) error {
	ps, err := catalogPermissions(c)
	if err != nil {
		return err
	}
	return mapErr(r.q.CreatePermissionCatalog(ctx, db.CreatePermissionCatalogParams{RealmID: c.RealmID, Prefix: c.Prefix, DisplayName: c.DisplayName,
		Permissions: ps, CreatedAt: formatTime(c.CreatedAt), UpdatedAt: formatTime(c.UpdatedAt)}))
}

func (r permissionCatalogs) Update(ctx context.Context, c port.PermissionCatalog) error {
	ps, err := catalogPermissions(c)
	if err != nil {
		return err
	}
	n, err := r.q.UpdatePermissionCatalog(ctx, db.UpdatePermissionCatalogParams{DisplayName: c.DisplayName, Permissions: ps,
		UpdatedAt: formatTime(c.UpdatedAt), RealmID: c.RealmID, Prefix: c.Prefix})
	return affected(n, err, "permission catalog")
}

func (r permissionCatalogs) Delete(ctx context.Context, realmID, prefix string) error {
	n, err := r.q.DeletePermissionCatalog(ctx, db.DeletePermissionCatalogParams{RealmID: realmID, Prefix: prefix})
	return affected(n, err, "permission catalog")
}
