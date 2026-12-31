package admin

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 管理 API との食い違いは server/app の TestSDK… で、本物のハンドラーを相手に確かめる。ここでは通信の扱いだけを見る。

// testAPI は handler を相手にする API と、待った時間の記録。
func testAPI(t *testing.T, auth Auth, h http.HandlerFunc) (*API, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	a, err := New(Config{BaseURL: srv.URL + "/", Auth: auth})
	if err != nil {
		t.Fatal(err)
	}
	waits := &[]time.Duration{}
	a.sleep = func(_ context.Context, d time.Duration) error { *waits = append(*waits, d); return nil }
	return a, waits
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `{"error":%q}`, code)
}

func TestNewChecksConfig(t *testing.T) {
	key := APIKey("k")
	for url, ok := range map[string]bool{"https://iam.example": true, "https://iam.example/realms/acme": true, "http://localhost:8081": true, "http://127.0.0.1:1": true,
		"http://[::1]:1": true, "http://iam.example": false, "http://localhost.evil.example": false, "iam.example": false, "": false, "ftp://iam.example": false,
		"https://user:pw@iam.example": false, "https://iam.example?x=1": false} {
		if _, err := New(Config{BaseURL: url, Auth: key}); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
	if _, err := New(Config{BaseURL: "http://iam.internal", Auth: key, AllowInsecureHTTP: true}); err != nil {
		t.Error(err)
	}
	if _, err := New(Config{BaseURL: "https://iam.example"}); err == nil {
		t.Error("no auth")
	}
}

func TestRetry(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name, method string
		status       int
		calls        int32 // 失敗し続けたときの呼び出しの回数
	}{
		{"get 503", "GET", 503, 4}, {"get 429", "GET", 429, 4}, {"get 500", "GET", 500, 1}, {"get 404", "GET", 404, 1},
		{"post 429", "POST", 429, 4}, {"post 503", "POST", 503, 1}, {"put 502", "PUT", 502, 1},
	} {
		var n atomic.Int32
		a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			if b, _ := io.ReadAll(r.Body); c.method != "GET" && string(b) != `{"a":1}` {
				t.Errorf("%s: body = %q", c.name, b)
			}
			fail(w, c.status, "x")
		})
		var in any
		if c.method != "GET" {
			in = map[string]int{"a": 1}
		}
		if err := a.Do(ctx, c.method, "/v1/x", in, nil); err == nil || n.Load() != c.calls {
			t.Errorf("%s: %d calls, %v", c.name, n.Load(), err)
		}
	}
	// 切れた接続：GET だけやり直す。
	for method, calls := range map[string]int32{"GET": 4, "POST": 1} {
		var n atomic.Int32
		a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) {
			n.Add(1)
			// 応答の途中で切る（標準のクライアントが自分でやり直さないように、始めの行は送る）。
			w.Header().Set("Content-Length", "10")
			_, _ = w.Write([]byte("{"))
			panic(http.ErrAbortHandler)
		})
		if err := a.Do(ctx, method, "/v1/x", nil, nil); err == nil || n.Load() != calls {
			t.Errorf("%s: %d calls, %v", method, n.Load(), err)
		}
	}
}

func TestRetryAfter(t *testing.T) {
	for after, want := range map[string]int{"7": 1, "120": 0} { // 長すぎる待ち時間は、待たずに返す
		n := 0
		a, waits := testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) {
			if n++; n == 1 {
				w.Header().Set("Retry-After", after)
				fail(w, 429, "rate_limited")
				return
			}
			_, _ = w.Write([]byte(`{}`))
		})
		err := a.Do(context.Background(), "GET", "/v1/x", nil, nil)
		if len(*waits) != want || (err == nil) != (want == 1) || (want == 1 && (*waits)[0] < 7*time.Second) {
			t.Errorf("after %s: waits %v, %v", after, *waits, err)
		}
	}
}

func TestTokenIsReusedAndRenewed(t *testing.T) {
	var issued, valid atomic.Int32
	valid.Store(1)
	a, _ := testAPI(t, ClientCredentials("sva_1", "s3cret"), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/admin/token" {
			if r.FormValue("client_id") != "sva_1" || r.FormValue("client_secret") != "s3cret" || r.Header.Get("Authorization") != "" {
				t.Errorf("token request: %v", r.Form)
			}
			_, _ = fmt.Fprintf(w, `{"access_token":"t%d","token_type":"Bearer","expires_in":600}`, issued.Add(1))
			return
		}
		if r.Header.Get("Authorization") != fmt.Sprintf("Bearer t%d", valid.Load()) {
			fail(w, 401, "authentication_failed")
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	call := func() error { return a.Do(context.Background(), "POST", "/v1/x", nil, nil) }
	for range 3 {
		if err := call(); err != nil {
			t.Fatal(err)
		}
	}
	if issued.Load() != 1 {
		t.Fatalf("issued %d tokens", issued.Load())
	}
	valid.Store(2) // t1 が失効した
	if err := call(); err != nil || issued.Load() != 2 {
		t.Fatalf("renew: %d %v", issued.Load(), err)
	}
	valid.Store(99) // 取り直しても断られるなら、繰り返さない
	if err := call(); !HasCode(err, "authentication_failed") || issued.Load() != 3 {
		t.Fatalf("still rejected: %d %v", issued.Load(), err)
	}
}

// トークンの口の一時的な失敗は、書き込みの前でもやり直す。書き込みは 1 回だけ送る。
func TestTokenEndpointIsRetried(t *testing.T) {
	tokens, writes := 0, 0
	a, _ := testAPI(t, ClientCredentials("sva_1", "s"), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/admin/token" {
			writes++
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if tokens++; tokens < 3 {
			fail(w, 503, "unavailable")
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"t","expires_in":600}`))
	})
	if err := a.Do(context.Background(), "POST", "/v1/x", nil, nil); err != nil || tokens != 3 || writes != 1 {
		t.Fatalf("tokens %d, writes %d, %v", tokens, writes, err)
	}
}

// 1 回ごとの時間切れはやり直し、呼び出し側の期限が切れたらやり直さない。
func TestTimeouts(t *testing.T) {
	var n atomic.Int32
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			<-stall
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	defer close(stall)
	a, err := New(Config{BaseURL: srv.URL, Auth: APIKey("k"), HTTPClient: &http.Client{Timeout: 100 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	a.sleep = func(context.Context, time.Duration) error { return nil }
	if err := a.Do(context.Background(), "GET", "/v1/x", nil, nil); err != nil || n.Load() != 2 {
		t.Fatalf("%d calls, %v", n.Load(), err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := a.Do(ctx, "GET", "/v1/x", nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
}

// トークンの取得は分け合い、待つ側は自分の期限でやめられる。始めた側がやめても、ほかは続けられる。
func TestTokenFetchIsShared(t *testing.T) {
	var issued atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	a, _ := testAPI(t, ClientCredentials("sva_1", "s"), func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/admin/token" {
			issued.Add(1)
			close(started)
			<-release
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":600}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	})
	call := func(ctx context.Context) error { return a.Do(ctx, "GET", "/v1/x", nil, nil) }
	first, cancel := context.WithCancel(context.Background())
	gaveUp, done := make(chan error, 1), make(chan error, 1)
	go func() { gaveUp <- call(first) }()
	<-started
	cancel()
	if err := <-gaveUp; !errors.Is(err, context.Canceled) {
		t.Fatalf("first: %v", err)
	}
	short, cancelShort := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancelShort()
	if err := call(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter: %v", err)
	}
	go func() { done <- call(context.Background()) }()
	close(release)
	if err := <-done; err != nil || issued.Load() != 1 {
		t.Fatalf("shared: %d tokens, %v", issued.Load(), err)
	}
}

func TestUpdateDoesNotClearSecrets(t *testing.T) {
	var body string
	a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		_, _ = w.Write([]byte(`{}`))
	})
	in, err := a.Connections().Input(AdminConnection{Id: "con_1", Slug: "google", ClientId: "cid", RedirectUris: []string{"https://a"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Connections().Update(context.Background(), "con_1", in); err != nil || body != `{"client_id":"cid","redirect_uris":["https://a"]}` {
		t.Fatalf("body = %s, %v", body, err)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	leaked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked = true }))
	defer other.Close()
	a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	})
	if err := a.Do(context.Background(), "POST", "/v1/x", map[string]string{"client_secret": "s"}, nil); err == nil || leaked {
		t.Fatalf("redirect: leaked=%v %v", leaked, err)
	}
}

func TestNotFoundNeedsTheCode(t *testing.T) {
	for body, want := range map[string]bool{`{"error":"not_found"}`: true, `{"error":"org_disabled"}`: false, `<html>404</html>`: false, ``: false} {
		a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(body))
		})
		_, err := a.Clients().Get(context.Background(), "cli_1")
		if err == nil || IsNotFound(err) != want {
			t.Errorf("%q: %v", body, err)
		}
		if err := a.Clients().Delete(context.Background(), "cli_1"); (err == nil) != want {
			t.Errorf("delete %q: %v", body, err)
		}
	}
}

// 空や変な ID が、一覧やほかの操作の口に届かない。
func TestBadIDsAreNotSent(t *testing.T) {
	ctx := context.Background()
	a, _ := testAPI(t, APIKey("k"), func(_ http.ResponseWriter, r *http.Request) { t.Errorf("sent %s %s", r.Method, r.URL) })
	for _, id := range []string{"", ".", "..", "a/b", "a:delete", "a?x", "a%2f", "a b"} {
		_, e1 := a.Clients().Get(ctx, id)
		_, e2 := a.Clients().Update(ctx, id, ClientInput{})
		_, e3 := a.OrgDomains(id).List(ctx)
		_, e4 := a.OrgDomains(id).Create(ctx, OrgDomainInput{})
		_, e5 := a.OrgSettings(id).Get(ctx)
		_, e6 := a.AppAccess("client", id).Put(ctx, AppAccessInput{})
		_, e7 := a.RiskType(id).Get(ctx)
		e8 := a.RemoveGroupMember(ctx, id, "user", "x")
		e9 := a.AppAccess("client", id).Reset(ctx)
		if slices.Contains([]error{e1, e2, e3, e4, e5, e6, e7, e8, e9, a.Clients().Delete(ctx, id), a.RevokeServiceAccountCredential(ctx, "sva_1", id)}, nil) {
			t.Errorf("%q was accepted", id)
		}
	}
}

func TestListStopsWhenTheCursorDoesNotMove(t *testing.T) {
	a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"orgs":[],"next_cursor":"c"}`)) })
	if _, err := a.Orgs().List(context.Background()); err == nil {
		t.Fatal("no error")
	}
	a, _ = testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) })
	if _, err := a.Orgs().List(context.Background()); err == nil {
		t.Fatal("a response without the list was taken as empty")
	}
}

func TestDiff(t *testing.T) {
	a := &API{}
	have := Client{ClientId: "cli_1", Name: "Shop", RedirectUris: []string{"https://b", "https://a"}, TokenEndpointAuthMethod: "none", IdTokenSignedResponseAlg: "ES256",
		PkceOptional: new(true)}
	got, err := a.Clients().Diff(ClientInput{Name: "Shop", RedirectUris: []string{"https://a", "https://b"}, TokenEndpointAuthMethod: "client_secret"}, have)
	if err != nil || len(got) != 2 || got[0].String() != "pkce_optional: true -> null" || got[1].String() != `token_endpoint_auth_method: "none" -> "client_secret"` {
		t.Fatalf("diff = %v %v", got, err)
	}
	got, err = a.Attributes().Diff(AttributeDefInput{Key: "k", Type: "integer"}, AttributeDef{Key: "k", Type: "string", MaxLength: new(256)})
	if err != nil || len(got) != 2 || got[0].Field != "max_length" || got[0].Replace || got[1].Field != "type" || !got[1].Replace {
		t.Fatalf("diff = %v %v", got, err)
	}
	// 変更の口が無いものは、どの項目も作り直し。期間は、書き方が違っても同じ時刻なら同じ。
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	tokyo := at.In(time.FixedZone("", 9*3600))
	b := RoleBinding{Id: "rb_1", Role: "r", PrincipalType: "user", PrincipalId: "usr_1", ValidUntil: &at}
	if got, err := a.RoleBindings().Diff(RoleBindingInput{Role: "r", PrincipalType: "user", PrincipalId: "usr_1", ValidUntil: &tokyo}, b); err != nil || len(got) != 0 {
		t.Fatalf("diff = %v %v", got, err)
	}
	if got, _ := a.RoleBindings().Diff(RoleBindingInput{Role: "r2", PrincipalType: "user", PrincipalId: "usr_1", ValidUntil: &at}, b); len(got) != 1 || !got[0].Replace {
		t.Fatalf("diff = %v", got)
	}
}

func TestSecretsAreNotPrinted(t *testing.T) {
	for _, auth := range []Auth{APIKey("s3cret"), ClientCredentials("id", "s3cret")} {
		cfg := Config{BaseURL: "https://iam.example", Auth: auth}
		a, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range []Auth{auth, a.auth} {
			if e, ok := x.(*exchanged); ok {
				e.value = "s3cret-token"
			}
		}
		for _, s := range []string{fmt.Sprintf("%v %+v %#v", cfg, cfg, cfg), fmt.Sprintf("%v %+v %#v", auth, auth, auth), fmt.Sprintf("%v %+v %#v", a, a, a)} {
			if strings.Contains(s, "s3cret") {
				t.Fatalf("printed: %s", s)
			}
		}
	}
	// サーバーの文字列の制御文字は、エラーに出さない。
	a, _ := testAPI(t, APIKey("k"), func(w http.ResponseWriter, _ *http.Request) { fail(w, 400, "bad\u001b[31m") })
	err := a.Do(context.Background(), "GET", "/v1/x?email=a@example.com", nil, nil)
	if e, ok := errors.AsType[*APIError](err); !ok || strings.ContainsRune(err.Error(), 0x1b) || strings.Contains(err.Error(), "example.com") || e.Status != 400 {
		t.Fatalf("error = %q", err)
	}
}

// 通信のエラーにも、クエリは出さない。原因は errors.Is で分かる。
func TestTransportErrorHidesTheQuery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a, _ := testAPI(t, APIKey("k"), func(http.ResponseWriter, *http.Request) {})
	err := a.Do(ctx, "GET", "/v1/admin/users?email=a@example.com", nil, nil)
	if !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("error = %v", err)
	}
	if err := a.Do(context.Background(), "GET", "/v1/admin/users?email=a@example.com\n", nil, nil); err == nil || strings.Contains(err.Error(), "example.com") {
		t.Fatalf("error = %v", err)
	}
}

// 同じ Auth を 2 つの接続先に使っても、片方のトークンをもう片方に送らない。
func TestTokensAreNotSharedBetweenServers(t *testing.T) {
	auth := ClientCredentials("sva_1", "s")
	for _, name := range []string{"a", "b"} {
		a, _ := testAPI(t, auth, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/admin/token" {
				_, _ = fmt.Fprintf(w, `{"access_token":%q,"expires_in":600}`, name)
				return
			}
			if got := r.Header.Get("Authorization"); got != "Bearer "+name {
				t.Errorf("%s got %q", name, got)
			}
			_, _ = w.Write([]byte(`{}`))
		})
		if err := a.Do(context.Background(), "GET", "/v1/x", nil, nil); err != nil {
			t.Fatal(err)
		}
	}
}

// 書き方をそろえるのは、iam もそうする項目だけ。
func TestDiffKeepsMeaningfulText(t *testing.T) {
	a := &API{}
	if got, err := a.Groups().Diff(GroupInput{Name: "2027-01-01T09:00:00+09:00"}, Group{Name: "2027-01-01T00:00:00Z"}); err != nil || len(got) != 1 {
		t.Errorf("a name that looks like a time: %v %v", got, err)
	}
	if got, err := a.Groups().Diff(GroupInput{Name: " dev "}, Group{Name: "dev"}); err != nil || len(got) != 0 {
		t.Errorf("group: %v %v", got, err)
	}
	if got, err := a.WSFedRelyingParties().Diff(WSFedRelyingPartyInput{Name: "Shop"}, WSFedRelyingParty{Name: " Shop "}); err != nil || !slices.ContainsFunc(got, func(c Change) bool { return c.Field == "name" }) {
		t.Errorf("ws-fed: %v %v", got, err)
	}
}
