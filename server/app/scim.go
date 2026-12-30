package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/imohiyoko/iam/authn/account"
	"github.com/imohiyoko/iam/authn/dpop"
	"github.com/imohiyoko/iam/authn/hook"
	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/authn/scim"
	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/manage"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

// SCIM 2.0 のサーバー（フィーチャー scim。ADR 0137）。Org の人事システムが、従業員の入社・異動・退職を反映する。
//
//	GET              /scim/v2/{ServiceProviderConfig,ResourceTypes,Schemas}
//	GET・POST        /scim/v2/{Users,Groups}
//	GET・PUT・PATCH・DELETE  /scim/v2/{Users,Groups}/{id}
//
// 呼び出し元は Org のサービスアカウントで、権限 org:provision が要る（Group の操作は org:groups も）。扱う Org はサービスアカウントの
// Org だけで、要求では選べない。見えるのは SCIM で作った（引き取った）ものだけ。

const scimPrefix = "/scim/v2"

func isSCIM(path string) bool { return strings.HasPrefix(path, scimPrefix+"/") }

// scimCall は1つの要求の、確かめた呼び出し元。
type scimCall struct {
	org   port.Org
	actor manage.Actor
}

func (c scimCall) scope() manage.Scope {
	return manage.Scope{RealmID: c.org.RealmID, OrgID: c.org.ID, OrgPublicID: c.org.PublicID}
}

// scimResult は応答。body が nil なら本文なし。users は権限や状態の変わったユーザー（内部 ID）。
type scimResult struct {
	status int
	body   any
	users  []string
}

type scimOp func(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, body []byte) (scimResult, error)

// newSCIMHandler は SCIM のハンドラ。フィーチャーが動いていなければ nil。
func newSCIMHandler(a *App) http.Handler {
	if !a.plan.IsActive(feature.SCIM) || a.orgs == nil {
		return nil
	}
	s := scimServer{a}
	mux := http.NewServeMux()
	for path, op := range map[string]scimOp{
		"GET /ServiceProviderConfig": s.config,
		"GET /ResourceTypes":         s.discovery(scim.ResourceTypes),
		"GET /ResourceTypes/{id}":    s.discovery(scim.ResourceTypes),
		"GET /Schemas":               s.discovery(scim.Schemas),
		"GET /Schemas/{id}":          s.discovery(scim.Schemas),
		"GET /Users":                 s.listUsers,
		"POST /Users":                s.createUser,
		"GET /Users/{id}":            s.getUser,
		"PUT /Users/{id}":            s.updateUser(scim.ParseUser),
		"PATCH /Users/{id}":          s.updateUser(scim.PatchUser),
		"DELETE /Users/{id}":         s.deleteUser,
		"GET /Groups":                s.listGroups,
		"POST /Groups":               s.createGroup,
		"GET /Groups/{id}":           s.getGroup,
		"PUT /Groups/{id}":           s.updateGroup,
		"PATCH /Groups/{id}":         s.updateGroup,
		"DELETE /Groups/{id}":        s.deleteGroup,
	} {
		method, p, _ := strings.Cut(path, " ")
		mux.HandleFunc(method+" "+scimPrefix+p, s.handle(op))
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeSCIMError(w, &scim.Error{Status: http.StatusNotFound})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		routed{mux}.ServeHTTP(w, r)
	})
}

type scimServer struct{ a *App }

func writeSCIM(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeSCIMError(w http.ResponseWriter, e *scim.Error) { writeSCIM(w, e.Status, e) }

// fail は err を SCIM の誤りにして返す。
func (s scimServer) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e, ok := errors.AsType[*scim.Error](err); ok {
		writeSCIMError(w, e)
		return
	}
	if _, ok := errors.AsType[*hook.DeniedError](err); ok {
		writeSCIMError(w, &scim.Error{Status: http.StatusForbidden, Detail: "denied by a flow hook"})
		return
	}
	code := errCodeOr(err, "")
	if _, ok := errors.AsType[*org.QuotaError](err); ok {
		writeSCIMError(w, &scim.Error{Status: http.StatusForbidden, Detail: code})
		return
	}
	switch {
	case errors.Is(err, org.ErrEmailDomainNotVerified):
		writeSCIMError(w, scim.InvalidValue(code))
		return
	case errors.Is(err, errs.NotFound):
		writeSCIMError(w, &scim.Error{Status: http.StatusNotFound, Detail: "resource not found"})
		return
	case errors.Is(err, errs.PermissionDenied):
		writeSCIMError(w, &scim.Error{Status: http.StatusForbidden, Detail: code})
		return
	case errors.Is(err, errs.Conflict):
		writeSCIMError(w, scim.Conflict(cmp.Or(code, "already exists")))
		return
	case errors.Is(err, errs.FailedPrecondition):
		writeSCIMError(w, &scim.Error{Status: http.StatusConflict, Detail: code})
		return
	case errors.Is(err, errs.Invalid):
		writeSCIMError(w, scim.InvalidValue(code))
		return
	}
	s.a.deps.Logger.ErrorContext(r.Context(), "dependency unavailable", "path", r.URL.Path, "error", err)
	writeSCIMError(w, &scim.Error{Status: http.StatusServiceUnavailable, Detail: "unavailable"})
}

// authenticate は Bearer（か DPoP）のサービスアカウントの API キー・アクセストークンを確かめる。使えなければ ok は偽で、応答は書いてある。
func (s scimServer) authenticate(w http.ResponseWriter, r *http.Request) (sa serviceaccount.Authenticated, ok bool) {
	unauthenticated := func(code string) {
		s.a.challenge(w, code, "")
		writeSCIMError(w, &scim.Error{Status: http.StatusUnauthorized, Detail: errs.CodeAuthenticationFailed})
	}
	scheme, key := authorization(r.Header.Get("Authorization"))
	// DPoP の方式で使えるのは、DPoP に結び付けたアクセストークンだけ（ADR 0113）。
	if key == "" || (scheme == dpop.Scheme && !serviceaccount.IsAccessToken(key)) {
		unauthenticated("invalid_token")
		return sa, false
	}
	err := s.a.deps.Storage.View(r.Context(), func(ctx context.Context, tx port.Tx) error {
		var err error
		sa, err = s.a.serviceAccounts.Authenticate(ctx, tx, s.a.realm.ID, key, s.a.deps.Clock.Now())
		return err
	})
	if errors.Is(err, serviceaccount.ErrInvalid) {
		unauthenticated("invalid_token")
		return sa, false
	}
	if err == nil {
		err = s.a.checkResourceBinding(r.Context(), r, scheme, key, provider.Binding{JKT: sa.JKT}, []string{s.a.issuer + r.URL.Path})
		if eb, bad := errors.AsType[*errBinding](err); bad {
			unauthenticated(eb.Code)
			return sa, false
		}
	}
	if err != nil {
		s.fail(w, r, err)
		return sa, false
	}
	return sa, true
}

// handle は認証と権限を確かめてから、op を1つのトランザクションで行う。
func (s scimServer) handle(op scimOp) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sa, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		if sa.Account.OrgID == "" {
			writeSCIMError(w, &scim.Error{Status: http.StatusForbidden, Detail: "a service account of an org is required"})
			return
		}
		// アドレスを保存しない構成（index_only）では userName を返せない。
		if s.a.accounts.IndexOnly {
			writeSCIMError(w, &scim.Error{Status: http.StatusNotImplemented, Detail: "SCIM needs stored email addresses"})
			return
		}
		body, err := io.ReadAll(r.Body) // 大きさは withCommon が制限する
		if err != nil {
			writeSCIMError(w, &scim.Error{Status: http.StatusRequestEntityTooLarge, Detail: "the body is too large or unreadable"})
			return
		}
		var res scimResult
		err = s.a.authzTx(r.Context(), func(ctx context.Context, tx port.Tx) error {
			o, err := tx.Orgs().Get(ctx, s.a.realm.ID, sa.Account.OrgID)
			if err != nil {
				return err
			}
			p := check.Principal{Type: port.PrincipalServiceAccount, ID: sa.Account.ID}
			c := scimCall{org: o, actor: manage.Actor{Principal: p, Audit: audit.Actor{Type: "service_account", ID: sa.Account.ID},
				RequestID: requestID(ctx), Context: serviceAccountContext(sa.Method, sa.AuthTime)}}
			allowed, err := s.a.authz.CheckTx(ctx, tx, s.a.realm.ID, check.Request{Principal: p, Action: role.PermOrgProvision, OrgID: o.ID, Context: c.actor.Context})
			if err != nil {
				return err
			}
			if !allowed {
				return errs.WithCode(errs.KindPermissionDenied, errs.CodePermissionDenied, "missing "+role.PermOrgProvision)
			}
			res, err = op(ctx, tx, c, r, body)
			return err
		})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, u := range res.users {
			s.a.sessions.Forget(r.Context(), s.a.realm.ID, u)
		}
		if res.body == nil {
			w.WriteHeader(res.status)
			return
		}
		if res.status == http.StatusCreated {
			w.Header().Set("Location", locationOf(res.body))
		}
		writeSCIM(w, res.status, res.body)
	}
}

func locationOf(body any) string {
	switch x := body.(type) {
	case scim.User:
		return x.Meta.Location
	case scim.Group:
		return x.Meta.Location
	}
	return ""
}

func (s scimServer) base() string { return s.a.issuer + scimPrefix }

func (s scimServer) config(_ context.Context, _ port.Tx, _ scimCall, _ *http.Request, _ []byte) (scimResult, error) {
	return scimResult{status: http.StatusOK, body: scim.ServiceProviderConfig(s.base() + "/ServiceProviderConfig")}, nil
}

// discovery は固定のリソースの一覧か、{id} の1つを返す。
func (s scimServer) discovery(all func(base string) []any) scimOp {
	return func(_ context.Context, _ port.Tx, _ scimCall, r *http.Request, _ []byte) (scimResult, error) {
		rs := all(s.base())
		id := r.PathValue("id")
		if id == "" {
			return scimResult{status: http.StatusOK, body: scim.NewList(len(rs), 1, rs)}, nil
		}
		for _, x := range rs {
			if x.(map[string]any)["id"] == id {
				return scimResult{status: http.StatusOK, body: x}, nil
			}
		}
		return scimResult{}, errs.New(errs.KindNotFound, "resource")
	}
}

func (s scimServer) meta(kind, id string, x port.SCIMResource) scim.Meta {
	created, updated := x.CreatedAt.UTC().Truncate(time.Millisecond), x.UpdatedAt.UTC().Truncate(time.Millisecond)
	return scim.Meta{ResourceType: kind, Created: &created, LastModified: &updated, Location: s.base() + "/" + kind + "s/" + id}
}

// page は startIndex（1 から）と count を読む。
func scimPage(r *http.Request) (start, count int, err error) {
	start, count = 1, scim.MaxPage
	for name, dst := range map[string]*int{"startIndex": &start, "count": &count} {
		if v := r.URL.Query().Get(name); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				return 0, 0, scim.InvalidValue(name + " must be an integer")
			}
			*dst = n
		}
	}
	return max(start, 1), min(max(count, 0), scim.MaxPage), nil
}

// list は一覧を返す。filter があれば find（無ければ errs.NotFound）、なければ scim_resources の順のページ。
func (s scimServer) list(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, kind port.SCIMKind, schema string,
	find func(f scim.Filter) (any, error), show func(x port.SCIMResource) (any, error)) (scimResult, error) {
	start, count, err := scimPage(r)
	if err != nil {
		return scimResult{}, err
	}
	if q := r.URL.Query().Get("filter"); q != "" {
		f, err := scim.ParseFilter(q, schema)
		if err != nil {
			return scimResult{}, err
		}
		var v any
		if f.Attr == "externalid" {
			var x port.SCIMResource
			if x, err = tx.SCIMResources().GetByExternalID(ctx, c.org.RealmID, c.org.ID, kind, f.Value); err == nil {
				v, err = show(x)
			}
		} else {
			v, err = find(f)
		}
		if errors.Is(err, errs.NotFound) {
			return scimResult{status: http.StatusOK, body: scim.NewList(0, start, nil)}, nil
		}
		if err != nil {
			return scimResult{}, err
		}
		if start > 1 || count == 0 {
			return scimResult{status: http.StatusOK, body: scim.NewList(1, start, nil)}, nil
		}
		return scimResult{status: http.StatusOK, body: scim.NewList(1, start, []any{v})}, nil
	}
	total, err := tx.SCIMResources().Count(ctx, c.org.RealmID, c.org.ID, kind)
	if err != nil {
		return scimResult{}, err
	}
	var out []any
	if start <= total && count > 0 {
		xs, err := tx.SCIMResources().List(ctx, c.org.RealmID, c.org.ID, kind, start-1, count)
		if err != nil {
			return scimResult{}, err
		}
		for _, x := range xs {
			v, err := show(x)
			if err != nil {
				return scimResult{}, err
			}
			out = append(out, v)
		}
	}
	return scimResult{status: http.StatusOK, body: scim.NewList(total, start, out)}, nil
}

func errUnsupportedFilter(attr string) error {
	return &scim.Error{Status: http.StatusBadRequest, Type: "invalidFilter", Detail: "cannot filter by " + attr}
}

// touch は externalID（nil なら今のまま）と更新の時刻を書く。
func (s scimServer) touch(ctx context.Context, tx port.Tx, x port.SCIMResource, externalID *string) (port.SCIMResource, error) {
	if externalID != nil {
		x.ExternalID = *externalID
	}
	x.UpdatedAt = s.a.deps.Clock.Now()
	return x, tx.SCIMResources().SetExternalID(ctx, x.RealmID, x.OrgID, x.Kind, x.ResourceID, x.ExternalID, x.UpdatedAt)
}

// ---------------------------------------------------------------------------
// Users

func (s scimServer) user(p org.Provisioned) scim.User {
	return scim.User{Schemas: []string{scim.SchemaUser}, ID: p.User.PublicID, ExternalID: p.Resource.ExternalID, UserName: p.Email,
		Emails: []scim.Email{{Value: p.Email, Type: "work", Primary: true}}, Active: p.Active, Meta: s.meta("User", p.User.PublicID, p.Resource)}
}

func (s scimServer) listUsers(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	of := func(p org.Provisioned, err error) (any, error) { return s.user(p), err }
	return s.list(ctx, tx, c, r, port.SCIMUser, scim.SchemaUser, func(f scim.Filter) (any, error) {
		switch f.Attr {
		case "username", "emails.value", "emails":
			return of(s.a.orgs.ProvisionedByEmail(ctx, tx, c.org, f.Value))
		case "id":
			return of(s.a.orgs.Provisioned(ctx, tx, c.org, f.Value))
		}
		return nil, errUnsupportedFilter(f.Attr)
	}, func(x port.SCIMResource) (any, error) { return of(s.a.orgs.ProvisionedOf(ctx, tx, c.org, x)) })
}

func (s scimServer) getUser(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	p, err := s.a.orgs.Provisioned(ctx, tx, c.org, r.PathValue("id"))
	return scimResult{status: http.StatusOK, body: s.user(p)}, err
}

func (s scimServer) createUser(ctx context.Context, tx port.Tx, c scimCall, _ *http.Request, body []byte) (scimResult, error) {
	in, err := scim.ParseUser(body)
	if err != nil {
		return scimResult{}, err
	}
	p, err := s.a.orgs.Provision(ctx, tx, c.org, *in.UserName, deref(in.ExternalID), c.actor.Audit, c.actor.RequestID)
	if err != nil {
		return scimResult{}, err
	}
	if in.Active != nil && !*in.Active {
		if p, err = s.setActive(ctx, tx, c, p, false); err != nil {
			return scimResult{}, err
		}
	}
	return scimResult{status: http.StatusCreated, body: s.user(p), users: []string{p.User.ID}}, nil
}

func (s scimServer) setActive(ctx context.Context, tx port.Tx, c scimCall, p org.Provisioned, active bool) (org.Provisioned, error) {
	if !active {
		// 止めると管理ユーザーはログインできなくなる。realm の運営者の権限を持つ人は止めない（Membership の停止と同じ）。
		if err := s.a.guardManagedOperator(ctx, tx, c.actor.Principal, c.actor.Context, c.org, p.User.ID); err != nil {
			return p, err
		}
	}
	changed, err := s.a.orgs.SetProvisionedActive(ctx, tx, c.org, p, active, c.actor.Audit, c.actor.RequestID)
	if err != nil || !changed {
		return p, err
	}
	return s.a.orgs.ProvisionedOf(ctx, tx, c.org, p.Resource)
}

// updateUser は PUT と PATCH。指定の無い項目は変えない。userName は変えられない。
func (s scimServer) updateUser(parse func([]byte) (scim.UserInput, error)) scimOp {
	return func(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, body []byte) (scimResult, error) {
		p, err := s.a.orgs.Provisioned(ctx, tx, c.org, r.PathValue("id"))
		if err != nil {
			return scimResult{}, err
		}
		in, err := parse(body)
		if err != nil {
			return scimResult{}, err
		}
		if in.UserName != nil {
			if email, err := account.NormalizeEmail(*in.UserName); err != nil || email != p.Email {
				return scimResult{}, scim.Immutable("userName")
			}
		}
		if in.ExternalID != nil || in.Active != nil {
			if p.Resource, err = s.touch(ctx, tx, p.Resource, in.ExternalID); err != nil {
				return scimResult{}, err
			}
		}
		if in.Active != nil {
			if p, err = s.setActive(ctx, tx, c, p, *in.Active); err != nil {
				return scimResult{}, err
			}
		}
		return scimResult{status: http.StatusOK, body: s.user(p), users: []string{p.User.ID}}, nil
	}
}

func (s scimServer) deleteUser(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	p, err := s.a.orgs.Provisioned(ctx, tx, c.org, r.PathValue("id"))
	if err != nil {
		return scimResult{}, err
	}
	// 消すと管理ユーザーはログインできなくなる。止めるとき（setActive）と同じく、realm の運営者の権限を持つ人は消さない。
	if err := s.a.guardManagedOperator(ctx, tx, c.actor.Principal, c.actor.Context, c.org, p.User.ID); err != nil {
		return scimResult{}, err
	}
	return scimResult{status: http.StatusNoContent, users: []string{p.User.ID}}, s.a.orgs.Deprovision(ctx, tx, c.org, p, c.actor.Audit, c.actor.RequestID)
}

// ---------------------------------------------------------------------------
// Groups

// scimGroup は SCIM が扱う Group。members は SCIM が扱うユーザーの所属（公開 ID から内部 ID。手で足したほかの所属は含まない）。
type scimGroup struct {
	port.Group
	res     port.SCIMResource
	members map[string]string
}

// group は Group を返す。SCIM で作ったものでなければ errs.NotFound。
func (s scimServer) group(ctx context.Context, tx port.Tx, c scimCall, publicID string, members bool) (scimGroup, error) {
	g, err := tx.Groups().GetByPublicID(ctx, c.org.RealmID, publicID)
	if err != nil {
		return scimGroup{}, err
	}
	x, err := tx.SCIMResources().Get(ctx, c.org.RealmID, c.org.ID, port.SCIMGroup, g.ID)
	if err != nil {
		return scimGroup{}, err
	}
	return s.withMembers(ctx, tx, c, scimGroup{Group: g, res: x}, members)
}

func (s scimServer) withMembers(ctx context.Context, tx port.Tx, c scimCall, g scimGroup, load bool) (scimGroup, error) {
	if !load {
		return g, nil
	}
	g.members = map[string]string{}
	ms, err := tx.Groups().ListMembers(ctx, c.org.RealmID, g.ID)
	if err != nil {
		return scimGroup{}, err
	}
	now := s.a.deps.Clock.Now()
	for _, m := range ms {
		if m.MemberType != port.PrincipalUser || m.Valid.Expired(now) {
			continue
		}
		switch _, err := tx.SCIMResources().Get(ctx, c.org.RealmID, c.org.ID, port.SCIMUser, m.MemberID); {
		case errors.Is(err, errs.NotFound):
			continue
		case err != nil:
			return scimGroup{}, err
		}
		u, err := tx.Users().Get(ctx, c.org.RealmID, m.MemberID)
		if err != nil {
			return scimGroup{}, err
		}
		g.members[u.PublicID] = u.ID
	}
	return g, nil
}

func (g scimGroup) ids() []string {
	ids := make([]string, 0, len(g.members))
	for id := range g.members {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func (s scimServer) showGroup(g scimGroup) scim.Group {
	out := scim.Group{Schemas: []string{scim.SchemaGroup}, ID: g.PublicID, ExternalID: g.res.ExternalID, DisplayName: g.Name, Meta: s.meta("Group", g.PublicID, g.res)}
	if g.members != nil {
		ms := []scim.Member{}
		for _, id := range g.ids() {
			ms = append(ms, scim.Member{Value: id, Ref: s.base() + "/Users/" + id, Type: "User"})
		}
		out.Members = &ms
	}
	return out
}

// wantsMembers は応答に members を付けるか（excludedAttributes と attributes。RFC 7644 3.9）。
func wantsMembers(r *http.Request) bool {
	has := func(list string) bool {
		return slices.ContainsFunc(strings.Split(list, ","), func(x string) bool {
			x = strings.ToLower(strings.TrimSpace(x))
			x = strings.TrimPrefix(x, strings.ToLower(scim.SchemaGroup)+":")
			return x == "members" || strings.HasPrefix(x, "members.")
		})
	}
	q := r.URL.Query()
	if only := q.Get("attributes"); only != "" {
		return has(only)
	}
	return !has(q.Get("excludedAttributes"))
}

func (s scimServer) listGroups(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	members := wantsMembers(r)
	show := func(x port.SCIMResource) (any, error) {
		g, err := tx.Groups().Get(ctx, c.org.RealmID, x.ResourceID)
		if err != nil {
			return nil, err
		}
		sg, err := s.withMembers(ctx, tx, c, scimGroup{Group: g, res: x}, members)
		return s.showGroup(sg), err
	}
	return s.list(ctx, tx, c, r, port.SCIMGroup, scim.SchemaGroup, func(f scim.Filter) (any, error) {
		switch f.Attr {
		case "id":
			g, err := s.group(ctx, tx, c, f.Value, members)
			return s.showGroup(g), err
		case "displayname":
			gs, err := tx.Groups().ListByOrg(ctx, c.org.RealmID, c.org.ID)
			if err != nil {
				return nil, err
			}
			i := slices.IndexFunc(gs, func(g port.Group) bool { return g.Name == f.Value })
			if i < 0 {
				return nil, errs.New(errs.KindNotFound, "group")
			}
			x, err := tx.SCIMResources().Get(ctx, c.org.RealmID, c.org.ID, port.SCIMGroup, gs[i].ID)
			if err != nil {
				return nil, err
			}
			return show(x)
		}
		return nil, errUnsupportedFilter(f.Attr)
	}, show)
}

func (s scimServer) getGroup(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	g, err := s.group(ctx, tx, c, r.PathValue("id"), wantsMembers(r))
	return scimResult{status: http.StatusOK, body: s.showGroup(g)}, err
}

func (s scimServer) createGroup(ctx context.Context, tx port.Tx, c scimCall, _ *http.Request, body []byte) (scimResult, error) {
	in, err := scim.ParseGroup(body)
	if err != nil {
		return scimResult{}, err
	}
	g, err := s.a.manage.CreateGroup(ctx, tx, c.scope(), c.actor, *in.DisplayName)
	if err != nil {
		return scimResult{}, err
	}
	now := s.a.deps.Clock.Now()
	x := port.SCIMResource{RealmID: c.org.RealmID, OrgID: c.org.ID, Kind: port.SCIMGroup, ResourceID: g.ID, ExternalID: deref(in.ExternalID), CreatedAt: now, UpdatedAt: now}
	if err := tx.SCIMResources().Create(ctx, x); err != nil {
		return scimResult{}, err
	}
	sg := scimGroup{Group: g, res: x, members: map[string]string{}}
	var changed []string
	if in.Members != nil {
		if changed, err = s.setMembers(ctx, tx, c, sg, *in.Members); err != nil {
			return scimResult{}, err
		}
	}
	return scimResult{status: http.StatusCreated, body: s.showGroup(sg), users: changed}, nil
}

// updateGroup は PUT と PATCH。指定の無い項目は変えない（PUT で members が空の配列なら、所属をすべて外す）。
func (s scimServer) updateGroup(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, body []byte) (scimResult, error) {
	g, err := s.group(ctx, tx, c, r.PathValue("id"), true)
	if err != nil {
		return scimResult{}, err
	}
	var in scim.GroupInput
	if r.Method == http.MethodPatch {
		in, err = scim.PatchGroup(body, g.ids())
	} else {
		in, err = scim.ParseGroup(body)
	}
	if err != nil {
		return scimResult{}, err
	}
	if in.DisplayName != nil && *in.DisplayName != g.Name {
		if g.Group, err = s.a.manage.RenameGroup(ctx, tx, c.scope(), c.actor, g.Group, *in.DisplayName); err != nil {
			return scimResult{}, err
		}
	}
	var changed []string
	if in.Members != nil {
		if changed, err = s.setMembers(ctx, tx, c, g, *in.Members); err != nil {
			return scimResult{}, err
		}
	}
	if in.DisplayName != nil || in.ExternalID != nil || in.Members != nil {
		if g.res, err = s.touch(ctx, tx, g.res, in.ExternalID); err != nil {
			return scimResult{}, err
		}
	}
	return scimResult{status: http.StatusOK, body: s.showGroup(g), users: changed}, nil
}

// setMembers は SCIM が扱うユーザーの所属を want（公開 ID）に合わせ、変えたユーザーを返す。g.members も直す。
// 足すのは、付与された権限を呼び出し元が持つ Group に限る（manage.AddMember）。
func (s scimServer) setMembers(ctx context.Context, tx port.Tx, c scimCall, g scimGroup, want []string) ([]string, error) {
	var changed []string
	target := func(publicID, id string) manage.Target {
		return manage.Target{Principal: check.Principal{Type: port.PrincipalUser, ID: id}, PublicID: publicID}
	}
	for _, publicID := range g.ids() {
		if slices.Contains(want, publicID) {
			continue
		}
		id := g.members[publicID]
		if err := s.a.manage.RemoveProvisionedMember(ctx, tx, c.scope(), c.actor, g.Group, target(publicID, id)); err != nil {
			return nil, err
		}
		delete(g.members, publicID)
		changed = append(changed, id)
	}
	for _, publicID := range want {
		if _, ok := g.members[publicID]; ok {
			continue
		}
		unknown := scim.InvalidValue("member " + strconv.Quote(publicID) + " is not a user of this directory")
		u, err := tx.Users().GetByPublicID(ctx, c.org.RealmID, publicID)
		if err == nil {
			_, err = tx.SCIMResources().Get(ctx, c.org.RealmID, c.org.ID, port.SCIMUser, u.ID)
		}
		if errors.Is(err, errs.NotFound) {
			return nil, unknown
		}
		if err != nil {
			return nil, err
		}
		err = s.a.manage.AddMember(ctx, tx, c.scope(), c.actor, g.Group, target(publicID, u.ID), port.Period{})
		if errors.Is(err, manage.ErrNotMember) {
			return nil, scim.InvalidValue("member " + strconv.Quote(publicID) + " is not active")
		}
		if err != nil {
			return nil, err
		}
		g.members[publicID] = u.ID
		changed = append(changed, u.ID)
	}
	return changed, nil
}

func (s scimServer) deleteGroup(ctx context.Context, tx port.Tx, c scimCall, r *http.Request, _ []byte) (scimResult, error) {
	g, err := s.group(ctx, tx, c, r.PathValue("id"), true)
	if err != nil {
		return scimResult{}, err
	}
	var changed []string
	for _, id := range g.members {
		changed = append(changed, id)
	}
	return scimResult{status: http.StatusNoContent, users: changed}, s.a.manage.DeleteGroup(ctx, tx, c.scope(), c.actor, g.Group)
}
