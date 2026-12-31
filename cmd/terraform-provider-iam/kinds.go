package main

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/sdk/admin"
)

// kind は Terraform のリソース 1 種類。項目は SDK の型から作り、ここには型から分からないことだけを書く。
type kind struct {
	name  string // iam_ に続く名前
	title string // エラーと説明に出す名前
	doc   string
	// parents は、どこに属するかを表す項目（会社の ID など）。必須で、変えると作り直し。
	parents []parent
	in      *typ
	outs    []output
	secrets []string // 秘密の入力
	// createOnly は、作るときにだけ使い、後から変えても何もしない入力。
	createOnly []string
	// merged は、中の項目ごとに更新される入力（SDK の Change.Field の前の部分）。
	merged []string
	// setting は、いつも 1 つある設定か（作る・消すが無く、上書きと既定に戻すことになる）。
	setting bool
	// absent は、決めていなければ読めない設定か。読めたなら、中身が空でも決めてある。
	absent bool
	// keeps は、destroy しても iam に残ることの説明。空なら消える（設定なら既定に戻る）。
	keeps string
	ops   ops
}

type parent struct{ name, doc string }

// output は iam が決める項目。
type output struct {
	name, doc string
	sensitive bool
	after     []string // この入力を変えると変わる
}

// item は iam から読んだもの。in は入力の項目、out は応答の全部の項目。
type item struct {
	id      string
	in, out map[string]any
}

// ops は管理 API の操作。p は parents の値、in は入力の JSON（省いた項目は無い）。
type ops interface {
	create(ctx context.Context, a *admin.API, p map[string]string, in map[string]any) (item, error)
	read(ctx context.Context, a *admin.API, p map[string]string, id string) (item, error)
	update(ctx context.Context, a *admin.API, p map[string]string, id string, in map[string]any) (item, error)
	remove(ctx context.Context, a *admin.API, p map[string]string, id string) error
	compare(want, have map[string]any) ([]admin.Change, error)
	replaces(field string) bool  // 変えるには作り直しが要る
	writeOnly(field string) bool // iam が返さない
}

type resourceOps[In, Out any] struct {
	of func(a *admin.API, p map[string]string) admin.Resource[In, Out]
}

func (o resourceOps[In, Out]) any() admin.Resource[In, Out] { return o.of(&admin.API{}, nil) }

func (o resourceOps[In, Out]) item(out Out) (item, error) {
	in, err := o.any().Input(out)
	return newItem(o.any().ID(out), in, out, err)
}

func newItem(id string, in, out any, err error) (item, error) {
	it := item{id: id}
	if err == nil {
		it.in, err = toMap(in)
	}
	if err == nil {
		it.out, err = toMap(out)
	}
	return it, err
}

func (o resourceOps[In, Out]) create(ctx context.Context, a *admin.API, p map[string]string, in map[string]any) (item, error) {
	want, err := fromMap[In](in)
	if err != nil {
		return item{}, err
	}
	out, err := o.of(a, p).Create(ctx, want)
	it, ierr := o.item(out)
	return it, errors.Join(err, ierr) // 作れた後の失敗でも ID は返し、なくさないようにする
}

func (o resourceOps[In, Out]) read(ctx context.Context, a *admin.API, p map[string]string, id string) (item, error) {
	out, err := o.of(a, p).Get(ctx, id)
	if err != nil {
		return item{}, err
	}
	return o.item(out)
}

func (o resourceOps[In, Out]) update(ctx context.Context, a *admin.API, p map[string]string, id string, in map[string]any) (item, error) {
	want, err := fromMap[In](in)
	if err != nil {
		return item{}, err
	}
	out, err := o.of(a, p).Update(ctx, id, want)
	if err != nil {
		return item{}, err
	}
	return o.item(out)
}

func (o resourceOps[In, Out]) remove(ctx context.Context, a *admin.API, p map[string]string, id string) error {
	err := o.of(a, p).Delete(ctx, id)
	if errors.Is(err, errors.ErrUnsupported) {
		return nil // kind.keeps で知らせる
	}
	return err
}

func (o resourceOps[In, Out]) compare(want, have map[string]any) ([]admin.Change, error) {
	return compare(o.any().Compare, want, have)
}

func compare[In any](f func(want, have In) ([]admin.Change, error), want, have map[string]any) ([]admin.Change, error) {
	w, err := fromMap[In](want)
	if err != nil {
		return nil, err
	}
	h, err := fromMap[In](have)
	if err != nil {
		return nil, err
	}
	return f(w, h)
}

func (o resourceOps[In, Out]) replaces(field string) bool  { return o.any().Replaces(field) }
func (o resourceOps[In, Out]) writeOnly(field string) bool { return o.any().WriteOnly(field) }

type settingOps[In, Out any] struct {
	of    func(a *admin.API, p map[string]string) admin.Setting[In, Out]
	id    func(p map[string]string) string
	reset func(ctx context.Context, s admin.Setting[In, Out]) error
}

func (o settingOps[In, Out]) item(p map[string]string, out Out) (item, error) {
	in, err := o.of(&admin.API{}, p).Input(out)
	return newItem(o.id(p), in, out, err)
}

func (o settingOps[In, Out]) create(ctx context.Context, a *admin.API, p map[string]string, in map[string]any) (item, error) {
	return o.update(ctx, a, p, "", in)
}

func (o settingOps[In, Out]) read(ctx context.Context, a *admin.API, p map[string]string, _ string) (item, error) {
	out, err := o.of(a, p).Get(ctx)
	if err != nil {
		return item{}, err
	}
	return o.item(p, out)
}

func (o settingOps[In, Out]) update(ctx context.Context, a *admin.API, p map[string]string, _ string, in map[string]any) (item, error) {
	want, err := fromMap[In](in)
	if err != nil {
		return item{}, err
	}
	out, err := o.of(a, p).Put(ctx, want)
	if err != nil {
		return item{}, err
	}
	return o.item(p, out)
}

func (o settingOps[In, Out]) remove(ctx context.Context, a *admin.API, p map[string]string, _ string) error {
	err := o.reset(ctx, o.of(a, p))
	if admin.IsNotFound(err) { // 属していたもの（会社や連携先）ごと消えている
		return nil
	}
	return err
}

func (o settingOps[In, Out]) compare(want, have map[string]any) ([]admin.Change, error) {
	return compare(o.of(&admin.API{}, nil).Compare, want, have)
}

func (settingOps[In, Out]) replaces(string) bool  { return false }
func (settingOps[In, Out]) writeOnly(string) bool { return false }

// memberOps は Group のメンバー。ID は「種類/ID」。変更の口は無い。
type memberOps struct{}

func memberItem(m admin.GroupMember) (item, error) {
	return newItem(m.PrincipalType+"/"+m.PrincipalId, m, m, nil)
}

func (o memberOps) create(ctx context.Context, a *admin.API, p map[string]string, in map[string]any) (item, error) {
	m, err := fromMap[admin.GroupMemberInput](in)
	if err != nil {
		return item{}, err
	}
	if err := a.AddGroupMember(ctx, p["group_id"], m); err != nil {
		return item{}, err
	}
	return memberItem(admin.GroupMember{PrincipalType: m.PrincipalType, PrincipalId: m.PrincipalId, ValidFrom: m.ValidFrom, ValidUntil: m.ValidUntil})
}

func (memberOps) read(ctx context.Context, a *admin.API, p map[string]string, id string) (item, error) {
	l, err := a.GroupMembers(ctx, p["group_id"])
	if err != nil {
		return item{}, err
	}
	for _, m := range l {
		if m.PrincipalType+"/"+m.PrincipalId == id {
			return memberItem(m)
		}
	}
	return item{}, &admin.APIError{Method: "GET", Path: "/v1/admin/groups/" + p["group_id"] + "/members", Status: 404, Code: "not_found"}
}

func (memberOps) update(context.Context, *admin.API, map[string]string, string, map[string]any) (item, error) {
	return item{}, errors.ErrUnsupported
}

func (memberOps) remove(ctx context.Context, a *admin.API, p map[string]string, id string) error {
	t, who, _ := strings.Cut(id, "/")
	return a.RemoveGroupMember(ctx, p["group_id"], t, who)
}

func (memberOps) compare(want, have map[string]any) ([]admin.Change, error) {
	var out []admin.Change
	for _, k := range []string{"principal_type", "principal_id", "valid_from", "valid_until"} {
		w, h := want[k], have[k]
		ws, _ := w.(string)
		hs, _ := h.(string)
		wt, werr := time.Parse(time.RFC3339, ws)
		ht, herr := time.Parse(time.RFC3339, hs)
		if w != h && (werr != nil || herr != nil || !wt.Equal(ht)) {
			out = append(out, admin.Change{Field: k, Have: h, Want: w, Replace: true})
		}
	}
	return out, nil
}

func (memberOps) replaces(string) bool  { return true }
func (memberOps) writeOnly(string) bool { return false }

func res[In, Out any](k kind, of func(a *admin.API, p map[string]string) admin.Resource[In, Out]) kind {
	k.in, k.ops = typeOf(reflect.TypeFor[In](), ""), resourceOps[In, Out]{of}
	return k
}

// set は 1 つだけある設定。zero は、既定に戻すときに書く内容（nil なら戻す口が無い）。
func set[In, Out any](k kind, zero *In, of func(a *admin.API, p map[string]string) admin.Setting[In, Out]) kind {
	k.in, k.setting = typeOf(reflect.TypeFor[In](), ""), true
	k.ops = settingOps[In, Out]{of: of,
		id: func(p map[string]string) string {
			if len(k.parents) == 0 {
				return k.name
			}
			var l []string
			for _, x := range k.parents {
				l = append(l, p[x.name])
			}
			return strings.Join(l, "/")
		},
		reset: func(ctx context.Context, s admin.Setting[In, Out]) error {
			if k.keeps != "" {
				return nil
			}
			if zero == nil {
				return s.Reset(ctx)
			}
			_, err := s.Put(ctx, *zero)
			return err
		}}
	return k
}

// kinds はすべてのリソース。
func kinds() []kind {
	org := []parent{{"org_id", "会社（Org）の ID。"}}
	sa := []parent{{"service_account_id", "サービスアカウントの ID。"}}
	provider := []parent{{"provider_id", "外部の発行者（`iam_workload_identity_provider`）の ID。"}}
	name := []parent{{"name", "名前。"}}
	out := []kind{
		res(kind{name: "client", title: "連携先", doc: "連携先（OIDC のクライアント）。`id` が client_id。",
			outs: []output{{name: "client_secret", sensitive: true, after: []string{"token_endpoint_auth_method"},
				doc: "client_secret。作ったとき（か、認証の方法を client_secret に変えたとき）にだけ返るので、取り込んだものでは空。"}}},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.ClientInput, admin.Client] {
				return a.Clients()
			}),
		set(kind{name: "client_token_exchange", title: "Token Exchange の許可", doc: "連携先に許す Token Exchange。消すと、何も許さない。",
			parents: []parent{{"client_id", "連携先の client_id。"}}}, &admin.TokenExchangePolicy{Audiences: []string{}},
			func(a *admin.API, p map[string]string) admin.Setting[admin.TokenExchangePolicy, admin.TokenExchangePolicy] {
				return a.TokenExchange(p["client_id"])
			}),
		res(kind{name: "role", title: "ロール", doc: "独自のロール。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.RoleInput, admin.Role] { return a.Roles() }),
		res(kind{name: "role_binding", title: "ロールの付与", doc: "ロールの付与。変更の口が無いので、変えると作り直す。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.RoleBindingInput, admin.RoleBinding] {
				return a.RoleBindings()
			}),
		res(kind{name: "group", title: "Group", doc: "realm の Group。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.GroupInput, admin.Group] {
				return a.Groups()
			}),
		{name: "group_member", title: "Group のメンバー", doc: "Group に直接入っている人・サービスアカウント・Group。変えると作り直す。",
			parents: []parent{{"group_id", "Group の ID。"}}, in: typeOf(reflect.TypeFor[admin.GroupMemberInput](), ""), ops: memberOps{}},
		res(kind{name: "org", title: "会社", createOnly: []string{"owner_id"}, doc: "会社（Org）。名前と持ち主は変えられず、変えると作り直しになる。消すと削除の予約になり、猶予の期間が過ぎると中身ごと消えるので、" +
			"`lifecycle { prevent_destroy = true }` を付ける。`owner_id` は作るときだけ使い、後から変えても何もしない。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.OrgInput, admin.Org] { return a.Orgs() }),
		res(kind{name: "org_domain", title: "会社のドメイン", doc: "会社のドメイン。`txt_name`・`txt_value` を DNS に置いた後の確かめは、画面か管理 API（`:verify`）で行う。", parents: org,
			outs: []output{{name: "status", doc: "確かめの状態。"}, {name: "txt_name", doc: "所有の証明に置く TXT レコードの名前。"}, {name: "txt_value", doc: "TXT レコードの値。"}}},
			func(a *admin.API, p map[string]string) admin.Resource[admin.OrgDomainInput, admin.OrgDomain] {
				return a.OrgDomains(p["org_id"])
			}),
		set(kind{name: "org_settings", title: "会社の設定", parents: org, doc: "会社の設定（セッションの寿命、ログインポリシーなど）。消すと、すべて既定に戻る。" +
			"iam は、全員が SSO で入れると分かると `require_sso` を自動でオンにするので、`login_policy` を書くなら `require_sso` も書く。"}, &admin.OrgSettings{},
			func(a *admin.API, p map[string]string) admin.Setting[admin.OrgSettings, admin.OrgSettingsView] {
				return a.OrgSettings(p["org_id"])
			}),
		res(kind{name: "attribute", title: "カスタム属性", doc: "カスタム属性の定義。`id` は `key` と同じ。型と暗号化を変えると作り直しになり、入っていた値は消える。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.AttributeDefInput, admin.AttributeDef] {
				return a.Attributes()
			}),
		res(kind{name: "service_account", title: "サービスアカウント", doc: "サービスアカウント。変更の口が無いので、変えると作り直す（ID と鍵も変わる）。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.ServiceAccountInput, admin.ServiceAccount] {
				return a.ServiceAccounts()
			}),
		res(kind{name: "service_account_credential", title: "サービスアカウントの鍵", parents: sa,
			doc:  "サービスアカウントの鍵。消すと無効になる。`secret` は state に入るので、state を暗号化する。CI には、鍵の要らない `iam_workload_identity_binding` を使う。",
			outs: []output{{name: "secret", sensitive: true, doc: "鍵。作ったときにだけ返るので、取り込んだものでは空。"}}},
			func(a *admin.API, p map[string]string) admin.Resource[admin.ServiceAccountCredentialInput, admin.ServiceAccountCredential] {
				return a.ServiceAccountCredentials(p["service_account_id"])
			}),
		res(kind{name: "connection", title: "外部の IdP への接続", secrets: []string{"client_secret"},
			doc: "外部の IdP（OIDC・OAuth）への接続。SAML と LDAP の接続は扱えない。iam は `client_secret` と `preset` を返さないので、画面で変えられても差分に出ない。" +
				"この接続でログインしている人がいると消せない。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.ConnectionInput, admin.AdminConnection] {
				return a.Connections()
			}),
		res(kind{name: "event_subscription", title: "イベントの購読", doc: "イベントの Webhook の購読。",
			outs: []output{{name: "secret", sensitive: true, doc: "署名の鍵。作ったときにだけ返るので、取り込んだものでは空。"}}},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.EventSubscriptionInput, admin.EventSubscriptionWithSecret] {
				return a.EventSubscriptions()
			}),
		res(kind{name: "permission_catalog", title: "権限のカタログ", doc: "連携先の権限のカタログ。`id` は `prefix` と同じ。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.PermissionCatalogCreate, admin.PermissionCatalog] {
				return a.PermissionCatalogs()
			}),
		res(kind{name: "oauth_resource", title: "自前の API", doc: "iam のトークンを受ける自前の API（リソースサーバー）。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.OAuthResourceInput, admin.OAuthResource] {
				return a.OAuthResources()
			}),
		res(kind{name: "saml_service_provider", title: "SAML の SP", doc: "iam を IdP として使う SAML の SP。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.SAMLServiceProviderInput, admin.SAMLServiceProvider] {
				return a.SAMLServiceProviders()
			}),
		res(kind{name: "wsfed_relying_party", title: "WS-Federation の RP", doc: "WS-Federation の RP。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.WSFedRelyingPartyInput, admin.WSFedRelyingParty] {
				return a.WSFedRelyingParties()
			}),
		res(kind{name: "workload_identity_provider", title: "外部の発行者", doc: "サービスアカウントのトークンに替えられる JWT の発行者（GitHub Actions など）。"},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.WorkloadIdentityProviderInput, admin.WorkloadIdentityProvider] {
				return a.WorkloadIdentityProviders()
			}),
		res(kind{name: "workload_identity_binding", title: "外部の発行者の結び付け", doc: "外部の発行者の JWT とサービスアカウントの結び付け。変えると作り直す。", parents: provider},
			func(a *admin.API, p map[string]string) admin.Resource[admin.WorkloadIdentityBindingInput, admin.WorkloadIdentityBinding] {
				return a.WorkloadIdentityBindings(p["provider_id"])
			}),
		res(kind{name: "realm", title: "realm", merged: []string{"settings", "settings.quota_count"}, keeps: "realm を消す口が無い",
			doc:  "realm（既定の realm の管理 API でだけ扱える）。省いた項目は今のまま変えない。既定の realm は設定ファイルで変える。",
			outs: []output{{name: "issuer", doc: "issuer の URL。", after: []string{"hosts"}}}},
			func(a *admin.API, _ map[string]string) admin.Resource[admin.RealmInput, admin.Realm] {
				return a.Realms()
			}),
		set(kind{name: "app_access", absent: true, title: "使える人の絞り込み", doc: "連携先を使える会社・Group・人の絞り込み。3 つとも空なら「だれも使えない」。消すと絞り込みをやめ、全員が使えるようになる。",
			parents: []parent{{"kind", "連携先の種類（`client`・`saml_sp`・`wsfed_rp`）。"}, {"app_id", "連携先の ID（`client` なら client_id）。"}}}, nil,
			func(a *admin.API, p map[string]string) admin.Setting[admin.AppAccessInput, admin.AppAccess] {
				return a.AppAccess(admin.AppKind(p["kind"]), p["app_id"])
			}),
		set(kind{name: "action_namespace", title: "操作の名前空間", doc: "操作の名前空間に求める認証の強さとリスクの境界。消すと、何も求めない。", parents: name}, &admin.ActionNamespaceInput{},
			func(a *admin.API, p map[string]string) admin.Setting[admin.ActionNamespaceInput, admin.ActionNamespace] {
				return a.ActionNamespace(p["name"])
			}),
		set(kind{name: "risk_type", title: "リスクの種類", doc: "リスクの種類。省いた `band` は今のまま変えない。", parents: name, keeps: "リスクの種類を消す口が無い。止めるには `enabled = false` にする"}, nil,
			func(a *admin.API, p map[string]string) admin.Setting[admin.RiskTypeInput, admin.RiskType] {
				return a.RiskType(p["name"])
			}),
		set(kind{name: "personal_access_token_policy", title: "Personal Access Token のポリシー", doc: "Personal Access Token のポリシー。消すと、realm では何も決めない。"},
			&admin.PersonalAccessTokenPolicyInput{AllowedScopes: []string{}},
			func(a *admin.API, _ map[string]string) admin.Setting[admin.PersonalAccessTokenPolicyInput, admin.PersonalAccessTokenPolicy] {
				return a.PersonalAccessTokenPolicy()
			}),
	}
	slices.SortFunc(out, func(a, b kind) int { return strings.Compare(a.name, b.name) })
	return out
}
