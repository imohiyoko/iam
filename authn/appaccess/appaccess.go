// Package appaccess は、連携先（OIDC の連携先・SAML の SP・WS-Federation の RP）ごとに使える会社・Group・人を絞る（ADR 0149）。
//
// 絞り込みを置いていない連携先は、今までどおり realm の全員が使える。置いた連携先は、足した相手のどれかに当たる人だけが使え、
// 相手が 1 つも無ければだれも使えない（fail closed）。
//
//   - Org：その Org に向けたログイン（active な Org か、認可要求の org）だけ。ほかの Org を active にしたままでは使えない
//     （Org のログインポリシーを通らずに入れないように）
//   - Group：有効期間の中の所属。Org の Group は、その Org に向けたログインだけ
//   - 人：どの Org に向けたログインでも使える
package appaccess

import (
	"context"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

// MaxSubjects は 1 つの連携先に足せる相手の数の上限。多い人数は Org か Group で足す。
const MaxSubjects = 200

var (
	// ErrDenied は、絞った連携先を使えない相手であること。
	ErrDenied = errs.WithCode(errs.KindPermissionDenied, "app_not_allowed", "not allowed to use the application")
	// ErrInvalid は絞り込みの内容の誤り。
	ErrInvalid = errs.WithCode(errs.KindInvalid, "invalid_app_access", "invalid app access")
)

func invalid(msg string) error { return errs.WithCode(errs.KindInvalid, "invalid_app_access", msg) }

// Checker は連携先を使えるかを確かめる。
type Checker struct {
	// NestedGroups は Group のネスト（フィーチャー nested_groups）。true なら、所属する Group を含む Group でも当たる。
	NestedGroups bool
}

// Check は userID が orgID（内部 ID。空なら Org なし）に向けて連携先 app を使えるかを確かめる。使えなければ ErrDenied。
// 使えるなら、Group の所属の期限で使えなくなりうる時刻を返す（無ければ nil）。Org の所属と状態は呼び出し側が確かめておく。
func (c Checker) Check(ctx context.Context, tx port.Tx, realmID string, app port.AppRef, userID, orgID string, now time.Time) (*time.Time, error) {
	a, err := tx.AppAccess().Get(ctx, realmID, app)
	if errors.Is(err, errs.NotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	groups := map[string]bool{}
	for _, s := range a.Subjects {
		switch s.Type {
		case port.AppSubjectOrg:
			if orgID != "" && s.ID == orgID {
				return nil, nil
			}
		case port.AppSubjectUser:
			if userID != "" && s.ID == userID {
				return nil, nil
			}
		case port.AppSubjectGroup:
			groups[s.ID] = true
		}
	}
	if len(groups) == 0 || userID == "" {
		return nil, ErrDenied
	}
	return c.checkGroups(ctx, tx, realmID, groups, userID, orgID, now)
}

func (c Checker) checkGroups(ctx context.Context, tx port.Tx, realmID string, groups map[string]bool, userID, orgID string, now time.Time) (*time.Time, error) {
	inScope := func(g port.Group) bool { return g.OrgID == "" || g.OrgID == orgID }
	gs, err := tx.Groups().ListByMember(ctx, realmID, port.PrincipalUser, userID)
	if err != nil {
		return nil, err
	}
	var until *time.Time
	allowed := false
	for _, g := range gs {
		if !g.Valid.Contains(now) || !inScope(g.Group) {
			continue
		}
		ok := groups[g.ID]
		if !ok && c.NestedGroups {
			if ok, err = nested(ctx, tx, realmID, groups, g.ID, inScope); err != nil {
				return nil, err
			}
		}
		switch {
		case !ok:
		case g.Valid.Until == nil:
			return nil, nil
		case !allowed || g.Valid.Until.After(*until):
			allowed, until = true, g.Valid.Until
		}
	}
	if !allowed {
		return nil, ErrDenied
	}
	return until, nil
}

// nested は groupID を（推移的に）含む Group に、足した Group があるか。
func nested(ctx context.Context, tx port.Tx, realmID string, groups map[string]bool, groupID string, inScope func(port.Group) bool) (bool, error) {
	up, err := tx.Groups().Ancestors(ctx, realmID, groupID)
	if err != nil {
		return false, err
	}
	for _, l := range up {
		if !groups[l.GroupID] {
			continue
		}
		g, err := tx.Groups().Get(ctx, realmID, l.GroupID)
		if err != nil {
			return false, err
		}
		if inScope(g) {
			return true, nil
		}
	}
	return false, nil
}

// App は絞る連携先と、監査ログに残す公開の ID と名前。
type App struct {
	Ref            port.AppRef
	PublicID, Name string
}

func (a App) details() map[string]any {
	return map[string]any{"app_kind": string(a.Ref.Kind), "app_id": a.PublicID, "name": a.Name}
}

// Subjects は使える相手の公開 ID。
type Subjects struct{ Orgs, Groups, Users []string }

// View は連携先の絞り込みの今の状態。Restricted が偽なら絞っていない。
type View struct {
	Restricted bool
	Subjects
	UpdatedAt *time.Time
}

// Service は絞り込みの管理。
type Service struct{ Clock clock.Clock }

// Get は連携先の絞り込みを返す。消えた相手は出さない。
func (s *Service) Get(ctx context.Context, tx port.Tx, realmID string, app App) (View, error) {
	a, err := tx.AppAccess().Get(ctx, realmID, app.Ref)
	if errors.Is(err, errs.NotFound) {
		return View{}, nil
	}
	if err != nil {
		return View{}, err
	}
	out := View{Restricted: true, UpdatedAt: &a.UpdatedAt}
	for _, x := range a.Subjects {
		var pub string
		var err error
		into := &out.Users
		switch x.Type {
		case port.AppSubjectOrg:
			var o port.Org
			o, err = tx.Orgs().Get(ctx, realmID, x.ID)
			pub, into = o.PublicID, &out.Orgs
		case port.AppSubjectGroup:
			var g port.Group
			g, err = tx.Groups().Get(ctx, realmID, x.ID)
			pub, into = g.PublicID, &out.Groups
		case port.AppSubjectUser:
			var u port.User
			u, err = tx.Users().Get(ctx, realmID, x.ID)
			pub = u.PublicID
		}
		if errors.Is(err, errs.NotFound) {
			continue
		}
		if err != nil {
			return View{}, err
		}
		*into = append(*into, pub)
	}
	for _, l := range [][]string{out.Orgs, out.Groups, out.Users} {
		slices.Sort(l)
	}
	return out, nil
}

// Put は連携先を使える相手を置き換える（監査ログ app_access.updated）。相手が 1 つも無ければだれも使えない。
// 無い相手・削除した相手は ErrInvalid。
func (s *Service) Put(ctx context.Context, tx port.Tx, realmID string, app App, in Subjects, actor audit.Actor, requestID string) (View, error) {
	if len(in.Orgs)+len(in.Groups)+len(in.Users) > MaxSubjects {
		return View{}, invalid("too many orgs, groups and users: use an org or a group")
	}
	subjects, err := resolve(ctx, tx, realmID, in)
	if err != nil {
		return View{}, err
	}
	now := s.Clock.Now()
	if err := tx.AppAccess().Put(ctx, port.AppAccess{RealmID: realmID, App: app.Ref, Subjects: subjects, CreatedAt: now, UpdatedAt: now}); err != nil {
		return View{}, err
	}
	v, err := s.Get(ctx, tx, realmID, app)
	if err != nil {
		return View{}, err
	}
	return v, s.record(ctx, tx, "app_access.updated", realmID, app, actor, requestID,
		map[string]any{"orgs": orEmpty(v.Orgs), "groups": orEmpty(v.Groups), "users": orEmpty(v.Users)})
}

func orEmpty(s []string) []string { return append([]string{}, s...) }

func resolve(ctx context.Context, tx port.Tx, realmID string, in Subjects) ([]port.AppSubject, error) {
	var out []port.AppSubject
	missing := func(kind, publicID string, err error) error {
		if err != nil && !errors.Is(err, errs.NotFound) {
			return err
		}
		return invalid("no such " + kind + ": " + publicID)
	}
	for _, p := range in.Orgs {
		o, err := tx.Orgs().GetByPublicID(ctx, realmID, p)
		if err != nil || o.DeletedAt != nil {
			return nil, missing("org", p, err)
		}
		out = append(out, port.AppSubject{Type: port.AppSubjectOrg, ID: o.ID})
	}
	for _, p := range in.Groups {
		g, err := tx.Groups().GetByPublicID(ctx, realmID, p)
		if err != nil {
			return nil, missing("group", p, err)
		}
		out = append(out, port.AppSubject{Type: port.AppSubjectGroup, ID: g.ID})
	}
	for _, p := range in.Users {
		u, err := tx.Users().GetByPublicID(ctx, realmID, p)
		if err != nil || u.Status != port.UserActive {
			return nil, missing("user", p, err)
		}
		out = append(out, port.AppSubject{Type: port.AppSubjectUser, ID: u.ID})
	}
	return out, nil
}

// Remove は絞り込みを外し、realm の全員が使えるようにする（監査ログ app_access.removed）。絞っていなければ errs.NotFound。
func (s *Service) Remove(ctx context.Context, tx port.Tx, realmID string, app App, actor audit.Actor, requestID string) error {
	if err := tx.AppAccess().Delete(ctx, realmID, app.Ref); err != nil {
		return err
	}
	return s.record(ctx, tx, "app_access.removed", realmID, app, actor, requestID, nil)
}

func (s *Service) record(ctx context.Context, tx port.Tx, typ, realmID string, app App, actor audit.Actor, requestID string, extra map[string]any) error {
	d := app.details()
	maps.Copy(d, extra)
	_, err := eventlog.Record(ctx, tx, s.Clock, audit.Event{Type: typ, Result: audit.ResultSuccess, RealmID: realmID, Actor: actor, RequestID: requestID, Details: d})
	return err
}

// Denied は、ログインした本人が連携先を使えなかったことを監査ログ（app_access.denied）に残す。e には本人・セッションなどを入れて渡す。
func (s *Service) Denied(ctx context.Context, tx port.Tx, app App, e audit.Event) error {
	e.Type, e.Result, e.Details = "app_access.denied", audit.ResultFailure, app.details()
	_, err := eventlog.Record(ctx, tx, s.Clock, e)
	return err
}

// Forget は消す連携先の絞り込みを消す（連携先の削除と同じトランザクションで、削除の後に呼ぶ）。
func Forget(ctx context.Context, tx port.Tx, realmID string, app port.AppRef) error {
	if err := tx.AppAccess().Delete(ctx, realmID, app); err != nil && !errors.Is(err, errs.NotFound) {
		return err
	}
	return nil
}
