package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// client は1つの iam の公開 API と OAuth のエンドポイントを呼ぶ。
type client struct {
	base      string
	http      *http.Client
	userAgent string
	v         vault
	now       func() time.Time
	info      func(format string, args ...any)
}

func (a *App) client(p Profile, v vault) *client {
	h := &http.Client{Timeout: 30 * time.Second}
	if a.Transport != nil {
		h.Transport = a.Transport
	}
	// 転送は追わない。307・308 の転送先にパスワードやトークンを送らないため。
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client{base: p.URL, http: h, userAgent: "iam-cli/" + a.Version, v: v, now: a.now, info: a.info}
}

// apiError は iam が返した拒否。
type apiError struct {
	Status     int
	Code       string   `json:"error"`
	Reasons    []string `json:"reasons"`
	RetryAfter string
}

func (e *apiError) Error() string {
	switch {
	case e.Status == http.StatusTooManyRequests:
		return fmt.Sprintf("試行が多すぎます。%s 秒ほど待ってからやり直してください", printable(e.RetryAfter))
	case e.Code == "bot_check_required":
		return "ボットの確認が求められました。CLI では答えられないので iam-cli login -browser を使ってください"
	case slices.Contains(e.Reasons, "policy.ip_allowlist"):
		return "この会社（Org）は、今のネットワーク（接続元の IP アドレス）からのログインを許していません"
	}
	if e.Status >= 500 {
		return fmt.Sprintf("iam が応えられません。しばらく待ってからやり直してください（HTTP %d %s）", e.Status, printable(e.Code))
	}
	s := fmt.Sprintf("iam に拒否されました（HTTP %d %s", e.Status, printable(e.Code))
	if len(e.Reasons) > 0 {
		s += ": " + printable(strings.Join(e.Reasons, ", "))
	}
	return s + "）"
}

// printable はサーバーの文字列から制御文字を除く（端末のエスケープを通さない）。
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return -1
		}
		return r
	}, s)
}

// deviceCookiePrefix は端末を見分ける Cookie の名前の始まり（realm ごとに後ろが付く）。
const deviceCookiePrefix = "__Host-iam_device"

// send は要求を送り、2xx の本文を out に読む。それ以外は *apiError。
// 端末の Cookie だけは持ち回る。持たないと、毎回「新しい端末からのログイン」として本人に通知される（ADR 0105）。
func (c *client) send(req *http.Request, out any) (*http.Response, error) {
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", "application/json")
	device, err := c.v.get(kindDevice)
	if err != nil && !errors.Is(err, ErrNoSecret) {
		c.info("端末の印を読めませんでした（新しい端末として扱われます）: %v\n", err)
	}
	if device != "" {
		req.Header.Set("Cookie", device)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("iam に接続できません: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	for _, ck := range resp.Cookies() {
		if v := ck.Name + "=" + ck.Value; strings.HasPrefix(ck.Name, deviceCookiePrefix) && ck.Value != "" && v != device {
			if err := c.v.set(kindDevice, v); err != nil {
				// ここで止めると、応答の中のセッションを読めず、失効させることもできなくなる。
				c.info("端末の印を保管庫に置けませんでした（次も新しい端末として扱われます）: %v\n", err)
			}
		}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("iam の応答を読めません: %w", err)
	}
	if resp.StatusCode/100 != 2 {
		e := &apiError{RetryAfter: resp.Header.Get("Retry-After")}
		_ = json.Unmarshal(b, e)
		e.Status = resp.StatusCode
		return resp, e
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return nil, fmt.Errorf("iam の応答の形が違います（-url は正しいですか）: %w", err)
		}
	}
	return resp, nil
}

func (c *client) json(ctx context.Context, method, path, bearer string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.send(req, out)
	if resp == nil {
		return 0, err
	}
	return resp.StatusCode, err
}

func (c *client) form(ctx context.Context, path string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err = c.send(req, out)
	return err
}

// loginResult は公開 API の LoginResult のうち CLI が使うもの。
type loginResult struct {
	ExpiresAt           time.Time `json:"expires_at"`
	UserID              string    `json:"user_id"`
	Token               string    `json:"token"`
	Next                string    `json:"next"`
	SecondFactorMethods []string  `json:"second_factor_methods"`
	OrgID               string    `json:"org_id"`
	OrgChoices          []string  `json:"org_choices"`
	Warnings            []struct {
		Code string `json:"code"`
	} `json:"warnings"`
}

func (c *client) logout(ctx context.Context, session string) error {
	_, err := c.json(ctx, http.MethodPost, "/v1/logout", session, nil, nil)
	return err
}

// discard は、使わないことにしたセッションを失効させる（中断した後でも送る。失敗しても期限で切れる）。
func (c *client) discard(ctx context.Context, session string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = c.logout(ctx, session)
}
