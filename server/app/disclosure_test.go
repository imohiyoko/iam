package app

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/authn/session"
	"github.com/imohiyoko/iam/authz/role"
)

// 本人確認の前の応答から、アカウントの有無・状態・認証手段の有無が分からない（design.md 4.9 の開示のルール）。
func TestNothingRevealedBeforeProof(t *testing.T) {
	l := newPasswordEnv(t)
	_, owner := l.operator(t, "root@example.com", role.RealmOwner)
	const pw = "a long and memorable passphrase"
	var suspended string
	for _, email := range []string{"pat@example.com", "sam@example.com"} {
		u, cookie := l.login(t, email)
		if status, res := l.mePost(t, cookie, "/v1/me/password:set", map[string]string{"password": pw}); status != 204 {
			t.Fatalf("set: %d %v", status, res)
		}
		suspended = u["user_id"].(string)
	}
	l.login(t, "mia@example.com") // パスワードなし
	if code, out := l.admin(t, "/v1/admin/users/"+suspended+"/suspensions", owner, map[string]any{"category": "tos_violation", "reason": "spam"}); code != 201 {
		t.Fatalf("suspend: %d %v", code, out)
	}
	accounts := []string{"nobody@example.com", "pat@example.com", "sam@example.com", "mia@example.com"}

	// shape は応答のうち、呼び出し側に見える形。値がその都度変わる項目は、名前と長さだけを比べる。
	shape := func(w *httptest.ResponseRecorder) string {
		var b strings.Builder
		names := make([]string, 0, len(w.Header()))
		for k := range w.Header() {
			names = append(names, k)
		}
		slices.Sort(names)
		b.WriteString(w.Result().Status + "\n" + strings.Join(names, ",") + "\n")
		body := decode(t, w)
		keys := make([]string, 0, len(body))
		for k := range body {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			v, _ := body[k].(string)
			if k == "flow_id" || k == "request_id" {
				v = strings.Repeat("x", len(v))
			}
			b.WriteString(k + "=" + v + "\n")
		}
		return b.String()
	}
	same := func(name string, call func(email string) *httptest.ResponseRecorder) {
		t.Helper()
		want := ""
		for _, email := range accounts {
			got := shape(call(email))
			if want == "" {
				want = got
			}
			if got != want {
				t.Errorf("%s: %s differs from an unknown account:\n%s\nwant:\n%s", name, email, got, want)
			}
		}
	}
	h := l.a.PublicHandler()
	same("wrong password", func(email string) *httptest.ResponseRecorder {
		w := l.do(t, h, "POST", "/v1/login/password", map[string]string{"email": email, "password": "not the right passphrase"})
		if w.Code != 401 {
			t.Fatalf("%s: %d %s", email, w.Code, w.Body)
		}
		return w
	})
	flows := map[string]string{}
	same("email start", func(email string) *httptest.ResponseRecorder {
		w := l.do(t, h, "POST", "/v1/login/email:start", map[string]string{"email": email})
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", email, w.Code, w.Body)
		}
		flows[email], _ = decode(t, w)["flow_id"].(string)
		return w
	})
	same("wrong email code", func(email string) *httptest.ResponseRecorder {
		return l.do(t, h, "POST", "/v1/login/email:verify", map[string]string{"flow_id": flows[email], "code": "not-a-code"})
	})
	same("wrong recovery code", func(email string) *httptest.ResponseRecorder {
		return l.do(t, h, "POST", "/v1/recovery/code:redeem", map[string]string{"email": email, "code": "AAAA-BBBB-CCCC-DDDD"})
	})
	same("recovery by email", func(email string) *httptest.ResponseRecorder {
		return l.do(t, h, "POST", "/v1/recovery/email:start", map[string]string{"email": email})
	})
}

// 1要素目がメールなら、メールのコードをもう一度確かめても2要素目を済ませたことにならない（design.md 4.1）。
func TestEmailIsNotASecondFactor(t *testing.T) {
	l := newLoginEnv(t)
	_, full := l.login(t, "pat@example.com")
	if _, status, res, _ := l.enrollTOTP(t, full); status != 200 {
		t.Fatalf("totp: %d %v", status, res)
	}
	restrictedOnly := func(res map[string]any, cookie string) {
		t.Helper()
		if res["next"] != "second_factor" || slices.Contains(res["second_factor_methods"].([]any), any("email")) {
			t.Fatalf("email login: %v", res)
		}
		if status, _ := l.me(t, cookie); status != 401 {
			t.Fatalf("session after email only: %d", status)
		}
	}
	res, restricted := l.login(t, "pat@example.com")
	restrictedOnly(res, restricted)
	// 2要素目を待つセッションの Cookie を付けて、同じメールでもう一度ログインする。
	l.hdr = []string{"Cookie", sessionCookie + "=" + restricted}
	res, again := l.login(t, "pat@example.com")
	l.hdr = nil
	restrictedOnly(res, again)
	// メールのコードを2要素目の口に出しても通らない。
	code := l.codes[len(l.codes)-1]
	if status, out, c := l.post(t, again, "/v1/login/second-factor:verify", map[string]string{"totp_code": code}); status == 200 || c != "" {
		t.Fatalf("email code as a second factor: %d %v", status, out)
	}
	if status, _ := l.me(t, again); status != 401 {
		t.Fatalf("session after an email code as a second factor: %d", status)
	}
}

// セッションの秘密は、最も詳しいログにも、通知にも、外に送るイベントにも出ない（design.md 5.2）。
func TestSessionSecretNeverLogged(t *testing.T) {
	var logs bytes.Buffer
	l := newLoginEnvDeps(t, nil, nil, func(d *Deps) {
		d.Logger = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	_, a := l.login(t, "pat@example.com")
	_, status, res, _ := l.enrollTOTP(t, a)
	if status != 200 {
		t.Fatalf("totp: %d %v", status, res)
	}
	_, b := l.login(t, "pat@example.com")
	l.do(t, l.a.PublicHandler(), "GET", "/v1/me", nil, "Authorization", "Bearer "+a)
	l.do(t, l.a.PublicHandler(), "GET", "/v1/me", nil, "Cookie", sessionCookie+"="+a+"x") // 壊れた値
	l.do(t, l.a.AdminHandler(), "GET", "/v1/admin/users", nil, "Authorization", "Bearer "+a)
	if status, _ := l.mePost(t, a, "/v1/me/sessions:logout", nil); status >= 500 {
		t.Fatalf("logout: %d", status)
	}
	if _, err := l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n, err := l.a.relay.Flush(context.Background()); err != nil || n == 0 {
		t.Fatalf("event sink: %d, %v", n, err)
	}
	l.a.deps.Logger.Debug("the logger is captured")
	if !strings.Contains(logs.String(), "the logger is captured") {
		t.Fatal("the log is not captured")
	}
	for _, tok := range []string{a, b} {
		_, secret, ok := session.SplitToken(tok)
		if !ok || len(secret) < 20 {
			t.Fatalf("token %q", tok)
		}
		for name, out := range map[string]string{"log": logs.String(), "notifications": l.notes.sent.String(), "event sink": l.e.out.String()} {
			if strings.Contains(out, secret) {
				t.Errorf("session secret in the %s", name)
			}
		}
	}
}
