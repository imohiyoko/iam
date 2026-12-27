package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type loginOptions struct{ browser, askPassword, noSave bool }

func (a *App) login(ctx context.Context, name string, p Profile, o loginOptions) error {
	v := a.vault(name, p)
	c := a.client(p, v)
	if o.browser {
		return a.loginBrowser(ctx, c, p, v)
	}
	if p.Email == "" {
		return errors.New("メールアドレスが登録されていません。iam-cli profile set で -email を足すか、-browser でログインしてください")
	}
	// 保管庫が使えなければ、パスワードを送る前に止まる。
	saved, err := v.get(kindPassword)
	if err != nil && !errors.Is(err, ErrNoSecret) {
		return storeError(err)
	}
	password := saved
	if password == "" || o.askPassword {
		if password, err = a.Prompt.Secret(ctx, p.Email+" のパスワード: "); err != nil {
			return err
		}
		if password == "" {
			return errors.New("パスワードが空です")
		}
	}
	res, err := c.passwordLogin(ctx, p.Email, password)
	if err != nil {
		if e, ok := errors.AsType[*apiError](err); ok && e.Status == http.StatusUnauthorized {
			if password == saved {
				return errors.New("ログインできませんでした。パスワードを変えたなら iam-cli login -ask-password で入れ直してください")
			}
			return errors.New("ログインできませんでした。メールアドレスとパスワードを確かめてください")
		} else if ok && e.Status == http.StatusNotFound {
			return errors.New("この iam ではパスワードでログインできません。iam-cli login -browser を使ってください")
		}
		return err
	}
	// ここから先でやめるときは、受け取ったセッションを残さない。
	done := false
	defer func() {
		if !done {
			c.discard(ctx, res.Token)
		}
	}()
	if res.Next == "second_factor" {
		next, err := a.secondFactor(ctx, c, res)
		if err != nil {
			return err
		}
		res = next
	}
	if res.Next != "" {
		return nextError(res.Next)
	}
	if p.Org != "" && res.OrgID != p.Org {
		next, err := c.switchOrg(ctx, res.Token, p.Org)
		if err != nil {
			return err
		}
		res = next
	}

	old, _ := v.getTimed(kindSession)
	if err := a.dropTokens(ctx, c, p, v); err != nil {
		return err
	}
	if err := v.setTimed(kindSession, timed{Token: res.Token, ExpiresAt: res.ExpiresAt}); err != nil {
		return storeError(err)
	}
	done = true
	if old.Token != "" {
		c.discard(ctx, old.Token)
	}
	for _, w := range res.Warnings {
		a.info("警告: %s\n", printable(w.Code))
	}
	if p.Org == "" && len(res.OrgChoices) > 0 {
		a.info("入れる会社（Org）が複数あります。profile set の -org で選べます: %s\n", printable(strings.Join(res.OrgChoices, ", ")))
	}
	a.info("%s としてログインしました（%s まで）\n", p.Email, res.ExpiresAt.Local().Format("2006-01-02 15:04"))
	// パスワードはログインが通ってから預ける。預けられなくてもログインは有効。
	if p.Store == StoreKeyring && !o.noSave && password != saved {
		if err := v.set(kindPassword, password); err != nil {
			a.info("パスワードは保管庫に置けませんでした（次も入力してください）: %v\n", err)
		} else {
			a.info("パスワードを OS の保管庫に置きました\n")
		}
	}
	return nil
}

func nextError(next string) error {
	switch next {
	case "enroll":
		return errors.New("この会社では2段階認証の登録が要ります。ブラウザの本人の画面で登録してから、やり直してください")
	case "cancel_deletion":
		return errors.New("このアカウントは削除の予定です。続けるなら、ブラウザで削除を取り消してください")
	case "remediation":
		return errors.New("このアカウントはロックされています。ブラウザでログインして解除してください")
	}
	return fmt.Errorf("ログインを終えるには、ブラウザでの操作が要ります（%s）", printable(next))
}

func (c *client) passwordLogin(ctx context.Context, email, password string) (loginResult, error) {
	var r loginResult
	_, err := c.json(ctx, http.MethodPost, "/v1/login/password", "", map[string]any{"email": email, "password": password, "return_token": true}, &r)
	return r, needToken(r, err)
}

func needToken(r loginResult, err error) error {
	if err == nil && r.Token == "" {
		return errors.New("iam の応答にトークンがありません（-url は正しいですか）")
	}
	return err
}

func (c *client) switchOrg(ctx context.Context, session, org string) (loginResult, error) {
	var r loginResult
	_, err := c.json(ctx, http.MethodPost, "/v1/me/orgs/"+url.PathEscape(org)+":switch", session, map[string]any{"return_token": true}, &r)
	if e, ok := errors.AsType[*apiError](err); ok && e.Status == http.StatusNotFound {
		return r, fmt.Errorf("会社（Org）%s に所属していません", org)
	}
	return r, needToken(r, err)
}

// codeMethods は CLI でコードを入れられる2要素目（使う順）。ほか（passkey・プッシュの承認）はブラウザで行う。
var codeMethods = []struct{ name, label string }{
	{"totp", "認証アプリのコード: "},
	{"hotp", "ハードウェアトークンのコード: "},
	{"sms", "SMS・電話で届いたコード: "},
}

const codeAttempts = 3

// secondFactor はコードを聞いて2要素目を確かめる。コードの元になる鍵は預からない（パスワードと同じ場所に置くと、2段階にならない）。
func (a *App) secondFactor(ctx context.Context, c *client, first loginResult) (loginResult, error) {
	var none loginResult
	i := slices.IndexFunc(codeMethods, func(m struct{ name, label string }) bool { return slices.Contains(first.SecondFactorMethods, m.name) })
	if i < 0 {
		return none, fmt.Errorf("この2段階認証（%s）は端末では行えません。iam-cli login -browser を使ってください", printable(strings.Join(first.SecondFactorMethods, ", ")))
	}
	m, flow := codeMethods[i], ""
	path := "/v1/login/second-factor/" + m.name
	if m.name != "totp" {
		var ch struct {
			FlowID string `json:"flow_id"`
		}
		if _, err := c.json(ctx, http.MethodPost, path+":begin", first.Token, map[string]any{}, &ch); err != nil {
			return none, err
		}
		flow = ch.FlowID
	}
	for n := 1; ; n++ {
		code, err := a.Prompt.Line(ctx, m.label)
		if err != nil {
			return none, err
		}
		code = strings.Join(strings.Fields(code), "")
		if code == "" {
			return none, errors.New("コードが空です")
		}
		var r loginResult
		if m.name == "totp" {
			_, err = c.json(ctx, http.MethodPost, "/v1/login/second-factor:verify", first.Token, map[string]any{"totp_code": code, "return_token": true}, &r)
		} else {
			_, err = c.json(ctx, http.MethodPost, path+":complete", first.Token,
				map[string]any{"flow_id": flow, "payload": map[string]string{"code": code}, "return_token": true}, &r)
		}
		if e, ok := errors.AsType[*apiError](err); ok && e.Status == http.StatusUnauthorized {
			if n < codeAttempts {
				a.info("コードが違います。もう一度入れてください\n")
				continue
			}
			return none, errors.New("コードを確かめられませんでした。はじめからやり直してください")
		}
		return r, needToken(r, err)
	}
}

func (a *App) loginBrowser(ctx context.Context, c *client, p Profile, v vault) error {
	if p.ClientID == "" {
		return fmt.Errorf("ブラウザでのログインには -client-id が要ります。iam に公開クライアント（戻り先 http://127.0.0.1%s）を登録し、profile set で指定してください", callbackPath)
	}
	if _, err := v.get(kindRefresh); err != nil && !errors.Is(err, ErrNoSecret) {
		return storeError(err)
	}
	t, err := a.authorizeInBrowser(ctx, c, p)
	if err != nil {
		return err
	}
	old, _ := v.getTimed(kindSession)
	err = a.dropTokens(ctx, c, p, v)
	if err == nil {
		err = v.delete(kindSession)
	}
	if err == nil {
		err = a.saveTokens(v, t)
	}
	if err != nil {
		_ = c.revoke(context.WithoutCancel(ctx), p, t.RefreshToken)
		return storeError(err)
	}
	if old.Token != "" {
		c.discard(ctx, old.Token)
	}
	email := idEmail(t.IDToken)
	if p.Email != "" && email != "" && !strings.EqualFold(email, p.Email) {
		a.info("注意: 登録のメールアドレス（%s）と違う人でログインしました\n", p.Email)
	}
	if email == "" {
		email = "ブラウザの本人"
	}
	a.info("%s としてログインしました\n", printable(email))
	return nil
}

// saveTokens はトークンを置く。使い終わったリフレッシュトークンは2度使えないので、新しいものを先に置く。
func (a *App) saveTokens(v vault, t tokenResponse) error {
	if t.RefreshToken != "" {
		if err := v.set(kindRefresh, t.RefreshToken); err != nil {
			return err
		}
	}
	// アクセストークンは置けなくてもよい（JWT は長く、Windows の保管庫の上限を超えることがある）。次は取り直す。
	if err := v.setTimed(kindAccess, timed{Token: t.AccessToken, ExpiresAt: a.now().Add(time.Duration(t.ExpiresIn) * time.Second)}); err != nil {
		return v.delete(kindAccess)
	}
	return nil
}

// dropTokens は前のアクセストークンとリフレッシュトークンを失効させて消す。
func (a *App) dropTokens(ctx context.Context, c *client, p Profile, v vault) error {
	if r, err := v.get(kindRefresh); err == nil && p.ClientID != "" {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := c.revoke(rctx, p, r); err != nil {
			a.info("前のトークンを失効させられませんでした（期限で切れます）: %v\n", err)
		}
	}
	if err := v.delete(kindAccess, kindRefresh); err != nil {
		return storeError(err)
	}
	return nil
}

// accessToken はサービスの API 向けのアクセストークンを返す。残っていればそれ、無ければリフレッシュ、だめならセッションで取り直す。
func (a *App) accessToken(ctx context.Context, p Profile, v vault, fresh bool) (string, error) {
	if p.ClientID == "" {
		return "", errors.New("サービスの API 向けのトークンには -client-id が要ります。iam 自身の API 向けなら iam-cli token -session を使ってください")
	}
	c := a.client(p, v)
	if t, err := v.getTimed(kindAccess); err == nil && !fresh && a.now().Add(30*time.Second).Before(t.ExpiresAt) {
		return t.Token, nil
	} else if err != nil && !errors.Is(err, ErrNoSecret) {
		return "", storeError(err)
	}
	r, err := v.get(kindRefresh)
	if err != nil && !errors.Is(err, ErrNoSecret) {
		return "", storeError(err)
	}
	if r != "" {
		t, err := c.refresh(ctx, p, r)
		if err == nil {
			return t.AccessToken, a.kept(v, t)
		}
		if e, ok := errors.AsType[*apiError](err); !ok || e.Code != "invalid_grant" {
			return "", err
		}
		if err := v.delete(kindAccess, kindRefresh); err != nil {
			return "", storeError(err)
		}
	}
	s, err := v.getTimed(kindSession)
	if errors.Is(err, ErrNoSecret) {
		return "", errLoginRequired
	}
	if err != nil {
		return "", storeError(err)
	}
	t, err := c.authorizeWithSession(ctx, p, s.Token)
	if err != nil {
		return "", err
	}
	return t.AccessToken, a.kept(v, t)
}

func (a *App) kept(v vault, t tokenResponse) error {
	if err := a.saveTokens(v, t); err != nil {
		return storeError(err)
	}
	return nil
}
