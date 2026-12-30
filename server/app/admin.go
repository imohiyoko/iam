package app

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/imohiyoko/iam/authn/dpop"
	"github.com/imohiyoko/iam/authn/loginlink"
	"github.com/imohiyoko/iam/authn/method/passkey"
	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/authn/pat"
	"github.com/imohiyoko/iam/authn/provider"
	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authz/check"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/shared/audit"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/eventlog"
	"github.com/imohiyoko/iam/shared/port"
)

type adminKey struct{}

// adminPrincipal は管理 API の呼び出し元。
type adminPrincipal struct {
	Type port.PrincipalType
	ID   string // 内部 ID（ユーザー）またはサービスアカウントの ID
	// Actor は監査ログの行為者（ユーザーは公開 ID。ADR 0045）。
	Actor audit.Actor
	// AuthenticatedAt は運営者のセッションの認証の時刻（サービスアカウントでは空）。
	AuthenticatedAt time.Time
	// Context は呼び出し元の認証の文脈（ADR 0084）。付与の条件と権限の検査に使う。
	Context *check.AuthContext
	// AccessToken はサービスアカウントがアクセストークンで呼んだか（API キーでは偽）。
	AccessToken bool
	// PAT はユーザーが Personal Access Token で呼んだか（ADR 0109）。権限は Context のスコープで絞り、max_auth_age は見ない。
	PAT bool
	// Console は運営者の画面のアクセストークンで呼んだか（ADR 0145）。max_auth_age は認可の auth_time で見る。
	Console bool
}

// withAdminAuth は管理 API の認証。Bearer のトークンが運営者のセッションならそのユーザー、PAT（ADR 0109）ならその本人
// （権限はスコープに絞る）、どちらでもなければサービスアカウントの API キーかアクセストークンとして確かめる。権限の判定は各操作で行う。
func (a *App) withAdminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, key := authorization(r.Header.Get("Authorization"))
		if scheme == "" || key == "" {
			next.ServeHTTP(w, r)
			return
		}
		// DPoP の方式で使えるのは、DPoP に結び付けたサービスアカウントのアクセストークンだけ（ADR 0113）。
		// 運営者の画面のアクセストークン（ADR 0145）も DPoP に結び付いている。
		if scheme == dpop.Scheme && !serviceaccount.IsAccessToken(key) && (a.console == nil || !consoleTokenShape(key)) {
			a.challenge(w, "invalid_token", "")
			next.ServeHTTP(w, r)
			return
		}
		var p adminPrincipal
		var sid string // 運営者のセッションのログインの系列
		if _, _, isSession := session.SplitToken(key); isSession {
			v, err := a.sessions.Validate(r.Context(), a.realm.ID, key)
			if err != nil && !errors.Is(err, session.ErrInvalid) {
				a.unavailable(w, r, err)
				return
			}
			// 制限つき（2要素目の確認待ち・登録待ち・復旧中）のセッションは管理 API では未認証として扱う（4.1）。
			if err != nil || v.PrincipalType != port.PrincipalUser || v.Restriction != port.RestrictionNone {
				next.ServeHTTP(w, r)
				return
			}
			p = adminPrincipal{Type: port.PrincipalUser, ID: v.PrincipalID, Actor: v.Actor(), AuthenticatedAt: v.AuthenticatedAt, Context: sessionContext(v)}
			sid = v.SID
		} else if pat.Looks(key) && a.pats != nil {
			var au pat.Authenticated
			err := a.deps.Storage.Tx(r.Context(), func(ctx context.Context, tx port.Tx) error {
				var err error
				au, err = a.authenticatePAT(ctx, tx, key)
				return err
			})
			if err != nil && !errors.Is(err, pat.ErrInvalid) {
				a.unavailable(w, r, err)
				return
			}
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			p = adminPrincipal{Type: port.PrincipalUser, ID: au.User.ID, Actor: audit.Actor{Type: "user", ID: au.User.PublicID},
				AuthenticatedAt: au.Token.CreatedAt, Context: patContext(au), PAT: true}
		} else if a.console != nil && consoleTokenShape(key) {
			// 運営者の画面の、管理 API に向けたアクセストークン（ADR 0145）。DPoP の証明が要る。
			cp, csid, ok, err := a.consolePrincipal(r, scheme, key)
			if eb, isBinding := errors.AsType[*errBinding](err); isBinding {
				a.challenge(w, eb.Code, "")
				next.ServeHTTP(w, r)
				return
			}
			if err != nil {
				a.unavailable(w, r, err)
				return
			}
			if !ok {
				next.ServeHTTP(w, r)
				return
			}
			p, sid = cp, csid
			w = &consoleChallenge{ResponseWriter: w, maxAge: a.cfg.Security.Session.MaxAuthAge.Default.D()}
		} else {
			var sa serviceaccount.Authenticated
			err := a.deps.Storage.View(r.Context(), func(ctx context.Context, tx port.Tx) error {
				var err error
				sa, err = a.serviceAccounts.Authenticate(ctx, tx, a.realm.ID, key, a.deps.Clock.Now())
				return err
			})
			if err != nil && !errors.Is(err, serviceaccount.ErrInvalid) {
				a.unavailable(w, r, err)
				return
			}
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			// DPoP に結び付けたトークンは、同じ鍵の証明でだけ通す。結び付けの無いトークンを DPoP の方式で示すのも拒む。
			err = a.checkResourceBinding(r.Context(), r, scheme, key, provider.Binding{JKT: sa.JKT}, a.adminURLs(r.URL.Path))
			if eb, ok := errors.AsType[*errBinding](err); ok {
				a.challenge(w, eb.Code, "")
				next.ServeHTTP(w, r)
				return
			}
			if err != nil {
				a.unavailable(w, r, err)
				return
			}
			p = adminPrincipal{Type: port.PrincipalServiceAccount, ID: sa.Account.ID, Actor: audit.Actor{Type: "service_account", ID: sa.Account.ID},
				Context: serviceAccountContext(sa.Method, sa.AuthTime), AccessToken: serviceaccount.IsAccessToken(key)}
		}
		ctx := context.WithValue(r.Context(), adminKey{}, p)
		if sid != "" {
			ctx = eventlog.WithLogin(ctx, sid, p.Actor.ID) // この操作の監査ログにログインの系列を付ける（ADR 0136）
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// denial は認証・認可の失敗。Status は 401 か 403。
type denial struct {
	Status int
	Body   adminapi.Error
}

// authorize は呼び出し元が perm を持つかを確かめる。未認証・再認証が要るなら 401、権限が無ければ 403。
// 運営者のセッションには直近の認証を求める（max_auth_age。4.11）。
func (a *App) authorize(ctx context.Context, perm string) (adminPrincipal, *denial, error) {
	return a.authorizeWith(ctx, perm, false)
}

// authorizeWith は authorize で、cached なら判定の材料のキャッシュを使う（数の多い問い合わせ。check の API）。
func (a *App) authorizeWith(ctx context.Context, perm string, cached bool) (adminPrincipal, *denial, error) {
	return a.authorizeOn(ctx, perm, check.Resource{}, cached)
}

// authorizeOn は authorizeWith で、判定の対象のリソースを res に限る（リソース単位の付与も効く）。
func (a *App) authorizeOn(ctx context.Context, perm string, res check.Resource, cached bool) (adminPrincipal, *denial, error) {
	p, ok := ctx.Value(adminKey{}).(adminPrincipal)
	if !ok {
		return p, &denial{http.StatusUnauthorized, adminapi.Error{Error: errs.CodeAuthenticationFailed}}, nil
	}
	// PAT はトークンの期限と realm のポリシーが max_auth_age の代わり（名前空間の要件の auth_within で締め出せる。ADR 0109）。
	if p.Type == port.PrincipalUser && !p.PAT {
		if age := a.cfg.Security.Session.MaxAuthAge.Default.D(); a.deps.Clock.Now().Sub(p.AuthenticatedAt) > age {
			return p, &denial{http.StatusUnauthorized, adminapi.Error{Error: "reauthentication_required"}}, nil
		}
		// 運営者の操作には、この iam に登録した passkey での認証を求める（ADR 0152）。外部 IdP（Org の SSO を含む）だけの
		// ログインでは通さない（上流の IdP が破られても、運営者の操作までは届かないように）。
		if a.cfg.Security.Operator.RequirePasskey && !operatorPasskey(p.Context) {
			return p, &denial{http.StatusUnauthorized, adminapi.Error{Error: errPasskeyRequired}}, nil
		}
	}
	var allowed bool
	var err error
	if cached {
		allowed, err = a.authz.Check(ctx, a.realm.ID, check.Request{Principal: check.Principal{Type: p.Type, ID: p.ID}, Action: perm, Resource: res, Context: p.Context})
	} else {
		err = a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
			var err error
			// 運営者の操作は数が少なく、取り消しをすぐに効かせたいので、キャッシュを使わずに判定する。
			allowed, err = a.authz.CheckTx(ctx, tx, a.realm.ID, check.Request{Principal: check.Principal{Type: p.Type, ID: p.ID}, Action: perm, Resource: res, Context: p.Context})
			return err
		})
	}
	if err != nil {
		return p, nil, err
	}
	if !allowed {
		return p, &denial{http.StatusForbidden, adminapi.Error{Error: errs.CodePermissionDenied}}, nil
	}
	return p, nil, nil
}

func (s adminServer) ClaimNotification(ctx context.Context, req adminapi.ClaimNotificationRequestObject) (adminapi.ClaimNotificationResponseObject, error) {
	p, d, err := s.a.authorize(ctx, role.PermNotificationsClaim)
	switch {
	case err != nil:
		return nil, err
	case d != nil && d.Status == http.StatusUnauthorized:
		return adminapi.ClaimNotification401JSONResponse{ErrorJSONResponse: adminapi.ErrorJSONResponse(d.Body)}, nil
	case d != nil:
		return adminapi.ClaimNotification403JSONResponse(d.Body), nil
	}
	sec, err := s.a.notify.Claim(ctx, s.a.realm.ID, req.Id)
	if errors.Is(err, notify.ErrNotClaimable) {
		return adminapi.ClaimNotification404JSONResponse{Error: "not_found"}, nil
	}
	if err != nil {
		return nil, err
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error {
		_, err := eventlog.Record(ctx, tx, s.a.deps.Clock, audit.Event{
			Type: "notification.claimed", Result: audit.ResultSuccess, RealmID: s.a.realm.ID,
			Actor: p.Actor, RequestID: requestID(ctx),
			Details: map[string]any{"notification_id": req.Id},
		})
		return err
	})
	if err != nil {
		return nil, err
	}
	out := adminapi.ClaimNotification200JSONResponse{To: sec.To, ExpiresAt: sec.ExpiresAt}
	if sec.Code != "" {
		out.Code = &sec.Code
	}
	if sec.Token != "" {
		out.Token = &sec.Token
	}
	return out, nil
}

// errPasskeyRequired は、運営者の操作に、この iam に登録した passkey での認証が要ること（ADR 0152）。
const errPasskeyRequired = "passkey_required"

// operatorPasskey は、認証の文脈が、この iam に登録した passkey での認証を含むか（amr に hwk。上流の fed:hwk は数えない）。
func operatorPasskey(c *check.AuthContext) bool {
	return c != nil && slices.Contains(c.AMR, passkey.AMRKey)
}

// operatorEnrollDenied は、passkey の登録を運営者に許さないかを返す（ADR 0152 の追記）。上流の IdP を破った人が、上流の
// セッションで運営者本人の passkey を足し、それでログインして管理 API に届く道を塞ぐ。security.operator.require_passkey が真で、
// 本人が realm の範囲の権限（運営者の権限。role.RealmOnly）を持つなら、その認証の amr に hwk（今の passkey）か link（運営者が
// 渡したログイン用リンク・復旧用リンク。iam operator create を含む）を求める。運営者でない人と、passkey 以外の方式は変えない。
func (a *App) operatorEnrollDenied(ctx context.Context, au auth, method string) (bool, error) {
	if !a.cfg.Security.Operator.RequirePasskey || method != passkey.Name || au.PrincipalType != port.PrincipalUser {
		return false, nil
	}
	if c := sessionContext(au.Validated); c != nil && (slices.Contains(c.AMR, passkey.AMRKey) || slices.Contains(c.AMR, loginlink.AMR)) {
		return false, nil
	}
	var gs []check.Grant
	err := a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		gs, err = a.authz.Grants(ctx, tx, a.realm.ID, check.Principal{Type: port.PrincipalUser, ID: au.PrincipalID}, "")
		return err
	})
	if err != nil {
		return false, err
	}
	for _, g := range gs {
		if slices.ContainsFunc(g.Permissions, role.RealmOnly) {
			return true, nil
		}
	}
	return false, nil
}
