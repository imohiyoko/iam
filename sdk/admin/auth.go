package admin

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"
)

// Auth は管理 API の認証の方法。
type Auth interface {
	token(ctx context.Context, a *API) (string, error)
	// expire は、断られた token を捨てる。取り直せるなら true。
	expire(token string) bool
	// bind は 1 つの API のための Auth を返す。覚えたトークンが、同じ Auth を使うほかの接続先に送られないようにする。
	bind() Auth
}

// APIKey はサービスアカウントの API キー（運営者のセッションのトークンや Personal Access Token も使える）。
func APIKey(key string) Auth {
	// 関数の中に持つ。構造体の項目にすると、API をログに出したときに鍵が出る。
	return tokenFunc(func(context.Context) (string, error) {
		if key == "" {
			return "", errors.New("API キーが空です")
		}
		return key, nil
	})
}

// ClientCredentials は、サービスアカウントの client_secret で短命のトークンを得る（ADR 0074）。
func ClientCredentials(clientID, clientSecret string) Auth {
	return &exchanged{form: func(context.Context) (url.Values, error) {
		return url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientSecret}}, nil
	}}
}

// WorkloadIdentity は、CI などの基盤が出した JWT を短命のトークンに替える（ADR 0116）。長く残る鍵を置かずに済む。
// subjectToken は呼ぶたびに新しい JWT を返す。clientID はサービスアカウントの ID で、結び付けが 1 つに決まるなら空でよい。
func WorkloadIdentity(clientID string, subjectToken func(context.Context) (string, error)) Auth {
	return &exchanged{form: func(ctx context.Context) (url.Values, error) {
		t, err := subjectToken(ctx)
		if err != nil {
			return nil, err
		}
		f := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "subject_token": {t},
			"subject_token_type": {"urn:ietf:params:oauth:token-type:jwt"}}
		if clientID != "" {
			f.Set("client_id", clientID)
		}
		return f, nil
	}}
}

type tokenFunc func(context.Context) (string, error)

func (f tokenFunc) token(ctx context.Context, _ *API) (string, error) { return f(ctx) }
func (tokenFunc) expire(string) bool                                  { return false }
func (f tokenFunc) bind() Auth                                        { return f }

// TokenFunc は、要求のたびに f の返すトークンを使う。取り直しと覚えておくことは f が受け持つ。
func TokenFunc(f func(context.Context) (string, error)) Auth { return tokenFunc(f) }

// exchanged は /v1/admin/token で得たトークンを、期限の少し前まで使い回す。
type exchanged struct {
	form func(context.Context) (url.Values, error)

	mu      sync.Mutex // 通信の間は持たない
	value   string
	until   time.Time
	pending *exchange
}

// exchange は進んでいる取得 1 回。done が閉じたら value か err が決まっている。
type exchange struct {
	done  chan struct{}
	value string
	err   error
}

// String と GoString は、ログに出したときにトークンを見せないためのもの。
func (*exchanged) String() string   { return "[redacted]" }
func (*exchanged) GoString() string { return "[redacted]" }

func (e *exchanged) bind() Auth { return &exchanged{form: e.form} }

func (e *exchanged) token(ctx context.Context, a *API) (string, error) {
	e.mu.Lock()
	if e.value != "" && time.Now().Before(e.until) {
		defer e.mu.Unlock()
		return e.value, nil
	}
	x := e.pending
	if x == nil {
		// 同時に要る呼び出しで 1 回の取得を分け合う。始めた呼び出しがやめても、ほかの呼び出しのために続ける。
		x = &exchange{done: make(chan struct{})}
		e.pending = x
		go e.fetch(context.WithoutCancel(ctx), a, x)
	}
	e.mu.Unlock()
	select {
	case <-x.done:
		return x.value, x.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (e *exchanged) fetch(ctx context.Context, a *API, x *exchange) {
	ctx, cancel := context.WithTimeout(ctx, 2*defaultTimeout)
	defer cancel()
	var life time.Duration
	x.value, life, x.err = e.exchange(ctx, a)
	e.mu.Lock()
	e.pending = nil
	if x.err == nil {
		e.value, e.until = x.value, time.Now().Add(life-min(life/5, 30*time.Second))
	}
	e.mu.Unlock()
	close(x.done)
}

func (e *exchanged) exchange(ctx context.Context, a *API) (string, time.Duration, error) {
	form, err := e.form(ctx)
	if err != nil {
		return "", 0, err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	if err := a.send(ctx, http.MethodPost, "/v1/admin/token", h, []byte(form.Encode()), &out); err != nil {
		return "", 0, err
	}
	if out.AccessToken == "" {
		return "", 0, errors.New("応答に access_token がありません")
	}
	return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
}

func (e *exchanged) expire(token string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.value == token { // ほかの goroutine が取り直していれば、そのまま使う
		e.value = ""
	}
	return true
}
