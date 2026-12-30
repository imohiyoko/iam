package app

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	dirldap "github.com/imohiyoko/iam/authn/method/ldap"
	"github.com/imohiyoko/iam/authn/saml"
	"github.com/imohiyoko/iam/shared/port"
)

// ホスト型ログイン画面（design.md 2.5）。公開 API の上に作り、作り込まない（テンプレートの差し替えと多言語化のみ）。
//
//	GET /login                 メール・外部プロバイダでのログイン
//	GET /login/email#token=…   メールのマジックリンク（要求したブラウザでだけ通る）
//	GET /login/link#token=…    運営者が発行したログイン用リンク（passkey を使えるなら、そのあとで登録を勧める。ADR 0152）
//	GET /login/oauth/callback  プロバイダからの戻り先（connection の redirect_uris に登録する）
//	POST /login/saml/acs       SAML の IdP からの応答（HTTP-POST。ADR 0098）。画面が完了の API に渡す
//	GET /login/saml/metadata/{connection}  SAML の SP のメタデータ（IdP に登録する）
//
// トークンは URL のフラグメントで受け取るため、サーバーのログにも Referer にも残らない。

//go:embed web
var webFS embed.FS

const hostedCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// texts は画面の文言。言語を足すときはここに足す。
type texts struct {
	Title, Email, SendCode, Or, ContinueWith, CodeSent, Code, Verify, UseAnother, Working, TOTP string
	// passkey でのログインと、運営者が渡したリンクのあとの登録（ADR 0152）。
	PasskeySignIn, PasskeyPrompt, PasskeyRegister, PasskeySkip string
	// PasskeyConfirm は2要素目の passkey の確認のボタン。UseTOTP は passkey を使えないときに認証アプリのコードへ切り替えるボタン。
	PasskeyConfirm, UseTOTP string
	// Password と、パスワードとメールのコードを切り替えるボタン（フィーチャー password）。
	Password, UsePassword, UseCode string
	// Recover は復旧への入口。Cancel はログインをやめて連携先に戻るリンク。
	Recover, Cancel string
	// Messages は API のエラーのコードなどに対応する文言（JS が使う）。
	Messages map[string]string
}

var catalog = map[string]texts{
	"en": { // #nosec G101 -- 画面の文言（passkey の語を含む）で、秘密ではない
		Title: "Sign in", Email: "Email address", SendCode: "Send code", Or: "or", ContinueWith: "Continue with",
		CodeSent: "If the address can sign in, we sent a 6-digit code. It expires in a few minutes.", Code: "Code",
		Verify: "Sign in", UseAnother: "Use another address", Working: "Signing in…", TOTP: "Code from your authenticator app",
		PasskeySignIn:   "Sign in with a passkey",
		PasskeyPrompt:   "Register a passkey on this device. Administrator features require signing in with a passkey registered here.",
		PasskeyRegister: "Register a passkey", PasskeySkip: "Not now", PasskeyConfirm: "Confirm with your passkey",
		UseTOTP:  "Use a code from your authenticator app instead",
		Password: "Password", UsePassword: "Sign in with a password", UseCode: "Get a code by email instead",
		Recover: "Can't sign in?", Cancel: "Cancel and return to the application",
		Messages: map[string]string{ // #nosec G101 -- 画面の文言（passkey の語を含む）で、秘密ではない
			"done": "You are signed in.", "linked": "The account is linked.", "warnings": "You are signed in. Please review your account security.",
			"authentication_failed": "Sign-in failed. Please try again.", "invalid_email": "Enter a valid email address.",
			"rate_limited": "Too many attempts. Please wait and try again.", "account_exists": "This email is already registered. Sign in with your email first, then link this provider.",
			"email_unverified": "The provider has not verified your email address.", "error": "Something went wrong. Please try again.",
			"second_factor_unsupported":  "Confirm with your passkey in the app to finish signing in.",
			"enroll_required":            "Set up two-step verification in the app to finish signing in.",
			"suspended":                  "This account is suspended.",
			"suspended.tos_violation":    "This account is suspended for violating the terms of service. Please contact support.",
			"suspended.customer_request": "This account was suspended by your administrator.",
			"suspended.security_risk":    "This account is temporarily suspended for your security. Please follow the recovery steps or contact support.",
			"suspended.billing":          "This account is suspended. Please check your contract or payment.",
			"outside_validity":           "This account cannot be used at this time.",
			"password_failed":            "The email address or password is incorrect.",
			"passkey_failed":             "The passkey could not be used. Please try again.",
			"reauthentication_required":  "For your security, sign in again to continue.",
			"passkey_required":           "Sign in with a passkey registered here to continue.",
		},
	},
	"ja": { // #nosec G101 -- 画面の文言（passkey の語を含む）で、秘密ではない
		Title: "ログイン", Email: "メールアドレス", SendCode: "コードを送る", Or: "または", ContinueWith: "次で続ける：",
		CodeSent: "ログインできるアドレスなら、6桁のコードを送りました。数分で期限が切れます。", Code: "コード",
		Verify: "ログイン", UseAnother: "別のアドレスを使う", Working: "ログインしています…", TOTP: "認証アプリのコード",
		PasskeySignIn:   "passkey でログイン",
		PasskeyPrompt:   "この端末に passkey を登録してください。管理の操作には、ここに登録した passkey でのログインが要ります。",
		PasskeyRegister: "passkey を登録する", PasskeySkip: "あとで", PasskeyConfirm: "passkey で確認する",
		UseTOTP:  "代わりに認証アプリのコードを使う",
		Password: "パスワード", UsePassword: "パスワードでログイン", UseCode: "代わりにメールでコードを受け取る",
		Recover: "ログインできないとき", Cancel: "ログインせずにアプリに戻る",
		Messages: map[string]string{ // #nosec G101 -- 画面の文言（passkey の語を含む）で、秘密ではない
			"done": "ログインしました。", "linked": "アカウントを連携しました。", "warnings": "ログインしました。アカウントの安全性を確認してください。",
			"authentication_failed": "ログインできませんでした。もう一度お試しください。", "invalid_email": "正しいメールアドレスを入力してください。",
			"rate_limited": "試行が多すぎます。しばらく待ってからお試しください。", "account_exists": "このメールは登録済みです。先にメールでログインしてから、このプロバイダを連携してください。",
			"email_unverified": "プロバイダでメールアドレスが確認されていません。", "error": "問題が起きました。もう一度お試しください。",
			"second_factor_unsupported":  "ログインを終えるには、アプリで passkey による確認をしてください。",
			"enroll_required":            "ログインを終えるには、アプリで2段階認証を設定してください。",
			"suspended":                  "このアカウントは停止されています。",
			"suspended.tos_violation":    "利用規約への違反により、このアカウントは停止されています。サポートにお問い合わせください。",
			"suspended.customer_request": "このアカウントは管理者により停止されています。",
			"suspended.security_risk":    "安全のため、このアカウントは一時的に停止されています。復旧の手順に従うか、サポートにお問い合わせください。",
			"suspended.billing":          "このアカウントは停止されています。契約やお支払いをご確認ください。",
			"outside_validity":           "このアカウントは今は使えません。",
			"password_failed":            "メールアドレスかパスワードが違います。",
			"passkey_failed":             "passkey を使えませんでした。もう一度お試しください。",
			"reauthentication_required":  "安全のため、続けるにはもう一度ログインしてください。",
			"passkey_required":           "続けるには、ここに登録した passkey でログインしてください。",
		},
	},
}

// hosted は画面を返す。
type hosted struct {
	a      *App
	tmpl   *template.Template
	assets http.Handler
	// accountUI は本人の画面がビルドされているか。
	accountUI bool
}

// newHosted はテンプレートを読む。dir が空なら組み込みのものを使う。dir の login.html で差し替えられる。
func newHosted(a *App, dir string) (*hosted, error) {
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		return nil, err
	}
	var src []byte
	if dir == "" {
		src, err = fs.ReadFile(sub, "login.html")
	} else {
		src, err = os.ReadFile(filepath.Join(dir, "login.html")) // #nosec G304 -- テンプレートの場所は運用者が設定する
	}
	if err != nil {
		return nil, fmt.Errorf("hosted login: %w", err)
	}
	t, err := template.New("login").Parse(string(src))
	if err != nil {
		return nil, fmt.Errorf("hosted login template: %w", err)
	}
	// 起動時に一度描いて、差し替えたテンプレートの誤りを起動時に見つける。
	if err := t.Execute(&bytes.Buffer{}, pageData{Lang: "en", T: catalog["en"], Messages: catalog["en"].Messages}); err != nil {
		return nil, fmt.Errorf("hosted login template: %w", err)
	}
	return &hosted{a: a, tmpl: t, assets: http.StripPrefix("/login/assets/", http.FileServerFS(sub)), accountUI: accountUIBuilt()}, nil
}

type pageData struct {
	Lang, Page, ReturnTo string
	// Base は realm を /realms/{slug} で指すときの接頭辞（ADR 0083）。
	Base        string
	T           texts
	Messages    map[string]string
	Connections []string
	// ConnectionTypes は connection の種類（oidc・saml）。画面がフローの開始の API を選ぶのに使う。
	ConnectionTypes map[string]string
	// SAMLResponse と RelayState は ACS に POST された値（saml_callback の画面だけ）。
	SAMLResponse, RelayState string
	// Passkey は passkey を使えるか（ログインのボタンと、リンクのあとの登録を出す）。
	Passkey bool
	// Password はメール + パスワードでログインできるか（フィーチャー password）。
	Password bool
	// Account は、2要素目の登録の続きを本人の画面（#/enroll）でできるか。Recover は復旧（#/recover）への入口を出すか（ADR 0163）。
	Account, Recover bool
	// Reason はログイン中の人をここに送った理由（loginReason）。画面が最初に伝える。
	Reason string
	// Cancel は、連携先からの認可要求でここに来たとき、ログインをやめて連携先に戻る URL（ADR 0169）。
	Cancel string
}

// loginReason は、ログイン中の人にもう一度ログインを求める理由。決まったコードだけを受け、ほかは空にする。
func loginReason(r *http.Request) string {
	switch s := r.URL.Query().Get("reason"); s {
	case "reauthentication_required", errPasskeyRequired:
		return s
	default:
		return ""
	}
}

// lang は Accept-Language から対応する言語を選ぶ。対応するものが無ければ英語。
func lang(r *http.Request) string {
	if l := acceptedLang(r); l != "" {
		return l
	}
	return "en"
}

// acceptedLang は Accept-Language のうち対応する言語を返す（品質値は見ず、書かれた順に最初に対応するもの）。無ければ空。
func acceptedLang(r *http.Request) string {
	for part := range strings.SplitSeq(r.Header.Get("Accept-Language"), ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		base, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if _, ok := catalog[base]; ok {
			return base
		}
	}
	return ""
}

var pages = map[string]string{
	"/login": "login", "/login/email": "magic_link", "/login/link": "link", "/login/oauth/callback": "oauth_callback",
	"/login/saml/acs": "saml_callback",
}

func (h *hosted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", hostedCSP)
	if strings.HasPrefix(r.URL.Path, "/login/assets/") {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/login/assets/")
		if name != "login.js" && name != "login.css" && name != "logout.js" && name != "wsfed.js" && name != "samlidp.js" && name != "formpost.js" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=300")
		h.assets.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, saml.MetadataPath) {
		h.serveSAMLMetadata(w, r)
		return
	}
	page, ok := pages[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	var d pageData
	switch {
	case page == "saml_callback" && r.Method == http.MethodPost:
		if d, ok = h.samlACS(w, r); !ok {
			return
		}
	case r.Method != http.MethodGet && r.Method != http.MethodHead, page == "saml_callback":
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	l := lang(r)
	d.Lang, d.Page, d.Base, d.T, d.Messages, d.ReturnTo = l, page, h.a.base, catalog[l], catalog[l].Messages, safeReturnTo(r.URL.Query().Get("return_to"))
	d.Passkey, d.Password = h.a.passkey() != nil, h.a.availableMethods().Password
	d.Account = h.accountUI
	d.Recover = h.accountUI && (h.a.recoveryAllows(recoveryByEmail) || h.a.recoveryAllows(recoveryByCode))
	if page == "login" {
		d.Reason, d.Cancel = loginReason(r), h.a.cancelURL(d.ReturnTo)
		var err error
		if d.Connections, d.ConnectionTypes, err = h.connections(r.Context()); err != nil {
			h.a.deps.Logger.ErrorContext(r.Context(), "hosted login: list connections", "error", err)
		}
	}
	var buf bytes.Buffer
	if err := h.tmpl.Execute(&buf, d); err != nil {
		h.a.deps.Logger.ErrorContext(r.Context(), "hosted login: render", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (h *hosted) connections(ctx context.Context) ([]string, map[string]string, error) {
	var out []string
	types := map[string]string{}
	err := h.a.deps.Storage.View(ctx, func(ctx context.Context, tx port.Tx) error {
		cs, err := tx.Connections().List(ctx, h.a.realm.ID)
		for _, c := range cs {
			// Org 専用 SSO はドメインから探す（ADR 0077）。LDAP は名前とパスワードの画面がまだ無いので出さない（ADR 0102）。
			if c.OwnerOrgID == "" && h.a.connectionUsable(c) && c.Type != dirldap.Type {
				out = append(out, c.Slug)
				types[c.Slug] = c.Type
			}
		}
		return err
	})
	return out, types, err
}

// isHosted は画面のパスかを返す。
func isHosted(path string) bool { return path == "/login" || strings.HasPrefix(path, "/login/") }

// safeReturnTo はログイン後の戻り先を、同じオリジンのパスに限る（オープンリダイレクトを防ぐ）。
// 画面の JS も解決後のオリジンを確かめるが、ここで先に絞る。ブラウザの URL の解析は制御文字を取り除き、
// バックスラッシュを "/" とみなし、ドット区間を畳むため（"/a/..//evil.example" は "//evil.example" になる）、
// それらを含む値と、"//" を含む値は受け付けない。
func safeReturnTo(s string) string {
	if !strings.HasPrefix(s, "/") || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '\\' }) {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.User != nil {
		return ""
	}
	// 復号したパスで見る（"%2e" は "."、"%2f" は "/"、"%5c" は "\\" になる）。
	if strings.Contains(u.Path, "//") || strings.Contains(u.Path, "\\") {
		return ""
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return ""
		}
	}
	return s
}
