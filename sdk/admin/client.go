package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTimeout = 30 * time.Second
	defaultRetries = 3
	maxRetryDelay  = 30 * time.Second
	maxBody        = 64 << 20
)

// Config は接続先と認証。
type Config struct {
	// BaseURL は管理 API の URL（`/v1` は付けない）。既定でない realm は、その realm のホスト名か `…/realms/<slug>` で指す。
	BaseURL string
	// Auth は認証の方法。APIKey・ClientCredentials・WorkloadIdentity・TokenFunc のどれか。
	Auth Auth
	// HTTPClient は通信に使う（プロキシ・独自の CA・クライアント証明書など）。nil なら 1 回 30 秒で打ち切る標準のもの。
	// 渡しても、転送（3xx）は追わない。
	HTTPClient *http.Client
	// UserAgent は User-Agent ヘッダー。空なら iam-sdk-go。
	UserAgent string
	// MaxRetries はやり直しの回数の上限。0 なら 3、負ならやり直さない。
	MaxRetries int
	// AllowInsecureHTTP は、自分のマシン以外への http を許す。トークンが平文で流れるので、
	// 経路をほかの方法で守っているとき（クラスタの中の mTLS など）だけ使う。
	AllowInsecureHTTP bool
}

// API は管理 API の呼び出し口。複数の goroutine から同時に使える。
type API struct {
	base      string
	auth      Auth
	http      http.Client
	userAgent string
	retries   int
	sleep     func(ctx context.Context, d time.Duration) error
}

// New は設定を確かめて API を作る。通信はしない。
func New(cfg Config) (*API, error) {
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("iam: BaseURL は https://host[/path] の形で指定してください")
	}
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (cfg.AllowInsecureHTTP || loopback(u.Hostname())):
	default:
		return nil, errors.New("iam: BaseURL は https にしてください（http は localhost か AllowInsecureHTTP のときだけ）")
	}
	if cfg.Auth == nil {
		return nil, errors.New("iam: Auth がありません")
	}
	a := &API{base: strings.TrimRight(cfg.BaseURL, "/"), auth: cfg.Auth.bind(), userAgent: cfg.UserAgent, retries: cfg.MaxRetries, sleep: sleep}
	if cfg.HTTPClient != nil {
		a.http = *cfg.HTTPClient
	} else {
		a.http.Timeout = defaultTimeout
	}
	// 転送先にトークンや秘密を送らない。
	a.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if a.userAgent == "" {
		a.userAgent = "iam-sdk-go"
	}
	if a.retries == 0 {
		a.retries = defaultRetries
	}
	return a, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// Do は管理 API を 1 回呼ぶ。path は `/v1/admin/...`（必要ならクエリも付ける）。in が nil でなければ JSON の本文にし、
// out が nil でなければ応答を読み込む。2xx でなければ [*APIError] を返す。
//
// やり直すのは、処理されていないと分かっている 429 と、GET とトークンの取得の一時的な失敗（502・503・504 と通信のエラー）だけ。
// 書き込みが途中で切れたときは、届いたかが分からないのでそのままエラーを返す。
func (a *API) Do(ctx context.Context, method, path string, in, out any) error {
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("iam: path は / で始めてください: %q", path)
	}
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return fmt.Errorf("iam: %s %s: %w", method, path, err)
		}
	}
	renewed := false
	for try := 0; ; try++ {
		token, err := a.auth.token(ctx, a)
		retryAs := method
		if err != nil {
			err = fmt.Errorf("iam: トークンを得られません: %w", err)
			retryAs = http.MethodGet // 本題の要求はまだ送っていないので、やり直してよい
		} else {
			h := http.Header{"Authorization": {"Bearer " + token}}
			if in != nil {
				h.Set("Content-Type", "application/json")
			}
			err = a.send(ctx, method, path, h, body, out)
		}
		if err == nil {
			return nil
		}
		// 期限切れや失効なら、トークンを取り直して 1 度だけやり直す（認証の前に断られているので、書き込みでも安全）。
		if e, ok := errors.AsType[*APIError](err); ok && e.Status == http.StatusUnauthorized && token != "" && !renewed && a.auth.expire(token) {
			renewed = true
			try--
			continue
		}
		wait, ok := retryDelay(ctx, retryAs, err, try)
		if !ok || try >= a.retries {
			return err
		}
		if serr := a.sleep(ctx, wait); serr != nil {
			return errors.Join(err, serr)
		}
	}
}

// send は要求を 1 回だけ送る。
func (a *API) send(ctx context.Context, method, path string, h http.Header, body []byte, out any) error {
	where, _, _ := strings.Cut(path, "?")
	fail := func(err error) error { return fmt.Errorf("iam: %s %s: %w", method, where, err) }
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, bytes.NewReader(body))
	if err != nil {
		return fail(withoutURL(err))
	}
	req.Header = h
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", a.userAgent)
	resp, err := a.http.Do(req)
	if err != nil {
		return fail(&transportError{withoutURL(err)})
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fail(&transportError{err})
	}
	if len(b) > maxBody {
		return fail(errors.New("応答が大きすぎます"))
	}
	if resp.StatusCode/100 != 2 {
		e := &APIError{Method: method, Path: where, Status: resp.StatusCode, RequestID: printable(resp.Header.Get("X-Request-Id")), retryAfter: resp.Header.Get("Retry-After")}
		var v struct {
			Error       string `json:"error"`
			Message     string `json:"message"`
			Description string `json:"error_description"`
		}
		if json.Unmarshal(b, &v) == nil {
			e.Code, e.Message = printable(v.Error), printable(v.Message)
			if e.Message == "" {
				e.Message = printable(v.Description)
			}
		}
		return e
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fail(fmt.Errorf("応答の形が違います（BaseURL は管理 API のものですか）: %w", err))
		}
	}
	return nil
}

// withoutURL は、net/http と net/url のエラーから URL を外す。クエリ（検索するメールアドレスなど）をログに残さない。
func withoutURL(err error) error {
	if e, ok := errors.AsType[*url.Error](err); ok {
		return e.Err
	}
	return err
}

func retryDelay(ctx context.Context, method string, err error, try int) (time.Duration, bool) {
	wait := min(time.Second<<min(try, 5), maxRetryDelay)
	wait = wait/2 + rand.N(wait/2) // #nosec G404 -- 待ち時間をずらすだけで、秘密には使わない
	if e, ok := errors.AsType[*APIError](err); ok {
		switch e.Status {
		case http.StatusTooManyRequests:
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if method != http.MethodGet {
				return 0, false
			}
		default:
			return 0, false
		}
		if s, perr := strconv.Atoi(e.retryAfter); perr == nil && s >= 0 {
			// 言われたより早くはやり直さない。長すぎるなら、待たずに呼び出し側に返す。
			d := time.Duration(min(s, 3600)) * time.Second
			return max(d, wait), d <= maxRetryDelay
		}
		return wait, true
	}
	_, transport := errors.AsType[*transportError](err)
	// 1 回ごとの時間切れ（http.Client.Timeout）は、呼び出し側の期限とは違うのでやり直す。
	return wait, transport && method == http.MethodGet && ctx.Err() == nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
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
