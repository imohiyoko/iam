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

// TokenFunc は、要求のたびに f の返すトークンを使う。取り直しと覚えておくことは f が受け持つ。
func TokenFunc(f func(context.Context) (string, error)) Auth { return tokenFunc(f) }

// exchanged は /v1/admin/token で得たトークンを、期限の少し前まで使い回す。
type exchanged struct {
	form func(context.Context) (url.Values, error)

	mu    sync.Mutex
	value string
	until time.Time
}

func (e *exchanged) token(ctx context.Context, a *API) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.value != "" && time.Now().Before(e.until) {
		return e.value, nil
	}
	form, err := e.form(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	h := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}
	if err := a.send(ctx, http.MethodPost, "/v1/admin/token", h, []byte(form.Encode()), &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errors.New("応答に access_token がありません")
	}
	life := time.Duration(out.ExpiresIn) * time.Second
	e.value, e.until = out.AccessToken, time.Now().Add(life-min(life/5, 30*time.Second))
	return e.value, nil
}

func (e *exchanged) expire(token string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.value == token { // ほかの goroutine が取り直していれば、そのまま使う
		e.value = ""
	}
	return true
}
