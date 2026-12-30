package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/imohiyoko/iam/authn/saml"
	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/authz/role"
	"github.com/imohiyoko/iam/server/adminapi"
	"github.com/imohiyoko/iam/server/metrics"
	"github.com/imohiyoko/iam/server/publicapi"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
	"github.com/imohiyoko/iam/shared/tracing"
)

// healthTimeout はヘルスチェックで依存先を確かめるときの上限。
const healthTimeout = 2 * time.Second

func (a *App) healthy(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	return a.deps.Storage.Ping(ctx) == nil
}

type publicServer struct{ a *App }

func (s publicServer) GetHealth(ctx context.Context, _ publicapi.GetHealthRequestObject) (publicapi.GetHealthResponseObject, error) {
	if !s.a.healthy(ctx) {
		return publicapi.GetHealth503JSONResponse{Status: publicapi.Unavailable}, nil
	}
	return publicapi.GetHealth200JSONResponse{Status: publicapi.Ok}, nil
}

// newPublicHandler は公開 API。ブラウザからの別オリジンの書き込み（CSRF）は CrossOriginProtection で拒否する（2.5）。
// OIDC Provider のエンドポイントは別のオリジンの連携先から呼ばれる（token は連携先のサーバー、authorize はトップレベルの遷移）ので、
// CrossOriginProtection の外に置く。
func newPublicHandler(a *App, login http.Handler) http.Handler {
	router := newColonMux()
	h := publicapi.HandlerWithOptions(publicapi.NewStrictHandlerWithOptions(publicServer{a}, nil, publicapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  a.requestError,
		ResponseErrorHandlerFunc: a.responseError,
	}), publicapi.StdHTTPServerOptions{BaseRouter: router, ErrorHandlerFunc: a.requestError})
	if a.acrActive() {
		h = withStepUp(h)
	}
	api := router.named(a.withLoginGuard(withNegotiate(a.withSession(h))))
	account := newAccountUI(a)
	csrf := http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHosted(r.URL.Path) {
			metrics.SetRoute(r.Context(), "/login")
			login.ServeHTTP(w, r)
			return
		}
		// 本人の画面（ADR 0144）。画面そのものを返すだけで、判定は画面が呼ぶ API がする。
		if isAccountUI(r.URL.Path) {
			metrics.SetRoute(r.Context(), accountPrefix)
			account.ServeHTTP(w, r)
			return
		}
		api.ServeHTTP(w, r)
	}))
	// WS-Federation（ADR 0110）は別のオリジンの RP からのトップレベルの遷移で届く。フィーチャーがオフなら API と同じ 404。
	federation := newWSFedHandler(a)
	// SAML の IdP（ADR 0115）も別のオリジンの SP からのトップレベルの遷移（GET と自動の POST）で届く。
	samlIdP := newSAMLIdPHandler(a)
	// SSF（ADR 0118）は受信側・送信側のサーバーから Bearer のトークン（または push の Authorization）で届く。
	signals := newSSFHandler(a)
	// SCIM（ADR 0137）は Org の人事システムのサーバーからサービスアカウントの Bearer で届く。
	provisioning := newSCIMHandler(a)
	endpoints := a.withLoginGuard(http.HandlerFunc(a.methodEndpoint))
	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isSAMLACS(r) {
			metrics.SetRoute(r.Context(), saml.ACSPath)
			login.ServeHTTP(w, r)
			return
		}
		if federation != nil && isWSFed(r.URL.Path) {
			federation.ServeHTTP(w, r)
			return
		}
		if samlIdP != nil && isSAMLIdP(r.URL.Path) {
			samlIdP.ServeHTTP(w, r)
			return
		}
		if signals != nil && isSSF(r.URL.Path) {
			signals.ServeHTTP(w, r)
			return
		}
		if provisioning != nil && isSCIM(r.URL.Path) {
			provisioning.ServeHTTP(w, r)
			return
		}
		// 方式のエンドポイント（ADR 0108）はウォレットなど、ブラウザでない相手から別オリジンで届く。
		if isMethodEndpoint(r) {
			metrics.SetRoute(r.Context(), methodEndpointRoute)
			endpoints.ServeHTTP(w, r)
			return
		}
		csrf.ServeHTTP(w, r)
	})
	provider := newOIDCHandler(a)
	if provider == nil {
		return protected
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isOIDC(r.URL.Path) {
			provider.ServeHTTP(w, r)
			return
		}
		protected.ServeHTTP(w, r)
	})
}

// isSAMLACS は SAML の ACS への POST かを返す。IdP から別サイトの POST で届くので、CrossOriginProtection の外に置く。
// ACS の画面は値を画面に渡すだけで状態を変えない（確かめるのは同じオリジンから呼ぶ完了の API。ADR 0098）。
func isSAMLACS(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == saml.ACSPath
}

func (s publicServer) Logout(ctx context.Context, _ publicapi.LogoutRequestObject) (publicapi.LogoutResponseObject, error) {
	if au, ok := authFrom(ctx); ok {
		err := s.a.sessions.Revoke(ctx, s.a.realm.ID, au.SessionID, au.PrincipalID, session.ReasonLogout,
			au.Actor(), requestID(ctx))
		if err != nil {
			return nil, err
		}
	}
	setCookie(ctx, s.a.clearSessionCookie())
	return publicapi.Logout204Response{}, nil
}

func unauthenticated() publicapi.UnauthenticatedJSONResponse {
	return publicapi.UnauthenticatedJSONResponse{Error: errs.CodeAuthenticationFailed}
}

func (s publicServer) ListMySessions(ctx context.Context, _ publicapi.ListMySessionsRequestObject) (publicapi.ListMySessionsResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.ListMySessions401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	list, err := s.a.sessions.List(ctx, s.a.realm.ID, au.PrincipalID)
	if err != nil {
		return nil, err
	}
	out := make([]publicapi.Session, 0, len(list))
	err = s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		for _, x := range list {
			v := publicapi.Session{Id: x.ID, AuthenticatedAt: x.AuthenticatedAt, LastSeenAt: x.LastSeenAt,
				ExpiresAt: x.ExpiresAt, AuthMethods: x.AuthMethods, Current: x.ID == au.SessionID}
			// 系列と端末は、本人が「自分ではない」セッションを見分けて切るのに使う（ADR 0133）。
			if x.SID != "" {
				v.Sid = &x.SID
			}
			started := session.LineageStart(x)
			v.LineageStartedAt = &started
			if x.DeviceID != "" {
				v.DeviceId = &x.DeviceID
			}
			if len(x.UserAgent) > 0 {
				ua, err := s.a.pii.Decrypt(ctx, tx.DataKeys(), x.PrincipalID, x.UserAgent, "session.user_agent")
				if err != nil {
					return err
				}
				if len(ua) > 0 {
					str := string(ua)
					v.UserAgent = &str
				}
			}
			out = append(out, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return publicapi.ListMySessions200JSONResponse{Sessions: out}, nil
}

func (s publicServer) RevokeMySession(ctx context.Context, req publicapi.RevokeMySessionRequestObject) (publicapi.RevokeMySessionResponseObject, error) {
	au, ok := authFrom(ctx)
	if !ok {
		return publicapi.RevokeMySession401JSONResponse{UnauthenticatedJSONResponse: unauthenticated()}, nil
	}
	if s.a.plan.IsActive(feature.TakeoverResponse) {
		// 先にいた方を守る：自分より先に始まった系列は、直近の認証と、その系列より前からの認証手段でのログインが要る（ADR 0133）。
		code, err := s.mayEnd(ctx, au, req.Id, true)
		switch {
		case errors.Is(err, errs.NotFound):
			return publicapi.RevokeMySession404JSONResponse{NotFoundJSONResponse: notFound()}, nil
		case err != nil:
			return nil, err
		case code == codeReauthRequired:
			return publicapi.RevokeMySession401JSONResponse{UnauthenticatedJSONResponse: reauthRequired()}, nil
		case code != "":
			return publicapi.RevokeMySession403JSONResponse{DeniedJSONResponse: publicapi.DeniedJSONResponse{Error: code}}, nil
		}
	}
	err := s.a.sessions.Revoke(ctx, s.a.realm.ID, req.Id, au.PrincipalID, session.ReasonUser,
		au.Actor(), requestID(ctx))
	if errors.Is(err, errs.NotFound) {
		return publicapi.RevokeMySession404JSONResponse{NotFoundJSONResponse: publicapi.NotFoundJSONResponse{Error: "not_found"}}, nil
	}
	if err != nil {
		return nil, err
	}
	return publicapi.RevokeMySession204Response{}, nil
}

// codeReauthRequired は直近の認証が要ること（401）。
const codeReauthRequired = "reauthentication_required"

// mayEnd は本人のセッション au が、本人のセッション targetID の系列を終わらせてよいかを確かめ、だめなら理由のコードを返す
// （直近の認証が無ければ codeReauthRequired、前からの認証手段が無ければ takeover.CodeOlderCredentialRequired）。
// 本人のセッションでなければ errs.NotFound。直近の認証の判定（要件の評価）は自分でトランザクションを開くので、その外で行う。
// allowStale なら、security.takeover.stale_after の間使われていない系列には前からの認証手段を求めない（失効だけ。報告の
// 端末の締め出しには使わない）。
func (s publicServer) mayEnd(ctx context.Context, au auth, targetID string, allowStale bool) (string, error) {
	var caller, target port.Session
	var stale bool
	err := s.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		var err error
		if target, err = tx.Sessions().Get(ctx, s.a.realm.ID, targetID); err != nil {
			return err
		}
		if target.PrincipalType != port.PrincipalUser || target.PrincipalID != au.PrincipalID {
			return errs.NotFound
		}
		if caller, err = tx.Sessions().Get(ctx, s.a.realm.ID, au.SessionID); err != nil {
			return err
		}
		if staleAfter := s.a.cfg.Security.Takeover.StaleAfter.D(); allowStale && staleAfter > 0 && takeover.Senior(caller, target) {
			stale, err = takeover.Stale(ctx, tx, target, staleAfter, s.a.deps.Clock.Now())
		}
		return err
	})
	if err != nil || !takeover.Senior(caller, target) {
		return "", err
	}
	if !s.recent(ctx, au, role.ActionMeSessions) {
		return codeReauthRequired, nil
	}
	if stale {
		return "", nil // 長く使われていない系列（認証手段を入れ替えた本人の古い端末）。直近の認証だけで切れる
	}
	err = s.a.deps.Storage.Tx(ctx, func(ctx context.Context, tx port.Tx) error { return takeover.CanEnd(ctx, tx, caller, target) })
	if c := errCode(err); c == takeover.CodeOlderCredentialRequired {
		return c, nil
	}
	return "", err
}

type adminServer struct{ a *App }

func (s adminServer) GetHealth(ctx context.Context, _ adminapi.GetHealthRequestObject) (adminapi.GetHealthResponseObject, error) {
	if !s.a.healthy(ctx) {
		return adminapi.GetHealth503JSONResponse{Status: adminapi.Unavailable}, nil
	}
	return adminapi.GetHealth200JSONResponse{Status: adminapi.Ok}, nil
}

func newAdminHandler(a *App) http.Handler {
	router := newColonMux()
	h := adminapi.HandlerWithOptions(adminapi.NewStrictHandlerWithOptions(adminServer{a}, nil, adminapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  a.requestError,
		ResponseErrorHandlerFunc: a.responseError,
	}), adminapi.StdHTTPServerOptions{BaseRouter: router, ErrorHandlerFunc: a.requestError})
	// nonce のチャレンジ（use_dpop_nonce）の応答にも DPoP-Nonce が付くよう、認証の外側に置く。
	return router.named(a.withDPoPNonce(a.withAdminAuth(h)))
}

// requestError は要求の形式の誤りを返す。内部の説明は返さない。
func (a *App) requestError(w http.ResponseWriter, r *http.Request, err error) {
	a.deps.Logger.InfoContext(r.Context(), "bad request", "path", r.URL.Path, "error", err)
	writeError(w, http.StatusBadRequest, "invalid_request")
}

// responseError は処理中のエラーを返す。外部に返すのは errs.Error.Code だけで、
// 内部向けの説明（Msg や DB のエラー）はログにだけ出す。
func (a *App) responseError(w http.ResponseWriter, r *http.Request, err error) {
	a.deps.Logger.ErrorContext(r.Context(), "request failed", "path", r.URL.Path, "error", err)
	var e *errs.Error
	code := "internal"
	if errors.As(err, &e) && e.Code != "" {
		code = e.Code
	}
	writeError(w, http.StatusInternalServerError, code)
}

// unavailable は依存先の障害を 503 で返す。認証の判定ができないときに使う（未ログインとして扱わない）。
func (a *App) unavailable(w http.ResponseWriter, r *http.Request, err error) {
	a.deps.Logger.ErrorContext(r.Context(), "dependency unavailable", "path", r.URL.Path, "error", err)
	writeError(w, http.StatusServiceUnavailable, "unavailable")
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// maxBodyBytes はリクエスト本文の上限。超えると本文の読み取りが失敗し、400 invalid_request になる。
const maxBodyBytes = 1 << 20

// withCommon はすべての応答に共通のヘッダーを付ける。リクエスト ID はログの相関に使う（design.md 6.4）。
// 本文の大きさもここで制限する（未認証で呼べる操作があるため）。接続元は trusted のプロキシを通して決める（ADR 0088）。
// m が nil でなければ、要求を listener の名前で数える（ADR 0157。本文の大きさの制限が元の ResponseWriter を使えるよう、その内側で包む）。
// acceptTrace なら、呼び出し元の traceparent の trace-id を引き継ぐ（ADR 0140）。
func withCommon(h http.Handler, trusted []netip.Prefix, acceptTrace bool, m *metrics.Metrics, listener string) http.Handler {
	h = m.HTTP(listener, h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		hdr := w.Header()
		rid := id.NewExternal(id.Request)
		ctx := context.WithValue(tracing.FromRequest(r, acceptTrace), requestIDKey{}, rid)
		ctx = context.WithValue(ctx, clientKey{}, clientOf(r, trusted))
		// 生成されたハンドラ（strict server）は *http.Request と ResponseWriter を受け取らないため、
		// Cookie の読み書きに使えるよう context に載せる。
		ctx = context.WithValue(ctx, httpKey{}, httpPair{w: w, r: r})
		r = r.WithContext(ctx)
		hdr.Set("X-Request-Id", rid)
		hdr.Set("X-Content-Type-Options", "nosniff")
		hdr.Set("Cache-Control", "no-store")
		hdr.Set("Referrer-Policy", "no-referrer")
		hdr.Set("X-Frame-Options", "DENY")
		h.ServeHTTP(w, r)
	})
}

type httpKey struct{}

type httpPair struct {
	w http.ResponseWriter
	r *http.Request
}

func httpFrom(ctx context.Context) httpPair {
	p, _ := ctx.Value(httpKey{}).(httpPair)
	return p
}

// setCookie は応答に Cookie を足す。ハンドラが応答を書く前に呼ぶ。
func setCookie(ctx context.Context, c *http.Cookie) {
	if p := httpFrom(ctx); p.w != nil {
		http.SetCookie(p.w, c)
	}
}

func cookie(ctx context.Context, name string) string {
	if p := httpFrom(ctx); p.r != nil {
		if c, err := p.r.Cookie(name); err == nil {
			return c.Value
		}
	}
	return ""
}
