package smtp

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/internal/testkit/smtptest"
	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/plugin"
	"github.com/imohiyoko/iam/shared/port"
)

const to = "pat@example.com"

var exp = time.Date(2026, 12, 28, 18, 10, 0, 0, time.UTC)

// notifier は s につなぐ Notifier を、設定ファイルと同じ道で作る。
func notifier(t *testing.T, s *smtptest.Server, opts map[string]string) *Notifier {
	t.Helper()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, s.CA, 0o600); err != nil {
		t.Fatal(err)
	}
	o := map[string]string{"host": s.Host, "port": s.Port, "ca_file": ca, "from": "Example ID <no-reply@example.com>", "timeout": "5s"}
	for k, v := range opts {
		o[k] = v
	}
	n, err := fromPlugin(plugin.Config{Options: o, Clock: clock.NewFake(exp.Add(-10 * time.Minute))})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func magicLink() (port.Notification, port.Delivery) {
	return port.Notification{ID: "ntf_1", Type: "magic_link", UserID: "usr_1", ExpiresAt: &exp, HasSecret: true},
		port.Delivery{To: to, Code: "123456", Token: "tok-en_1", Issuer: "https://id.example.com"}
}

func TestDeliver(t *testing.T) {
	for name, c := range map[string]struct {
		srv  *smtptest.Server
		opts map[string]string
		tls  bool
	}{
		"starttls + PLAIN": {&smtptest.Server{Auth: "PLAIN LOGIN", User: "u", Password: "pw"}, map[string]string{"username": "u", "password_env": "T_SMTP"}, true},
		"implicit + LOGIN": {&smtptest.Server{Implicit: true, Auth: "LOGIN", User: "u", Password: "pw"},
			map[string]string{"tls": "implicit", "username": "u", "password_env": "T_SMTP"}, true},
		"loopback without tls": {&smtptest.Server{NoStartTLS: true}, map[string]string{"tls": "none"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("T_SMTP", "pw")
			s := c.srv.Start(t)
			n := notifier(t, s, c.opts)
			if c.opts["password_env"] != "" && os.Getenv("T_SMTP") != "" {
				t.Fatal("the password is still in the environment")
			}
			x, d := magicLink()
			if err := n.Deliver(context.Background(), x, d); err != nil {
				t.Fatal(err)
			}
			ms := s.Mails()
			if len(ms) != 1 || ms[0].To != to || ms[0].From != "no-reply@example.com" || ms[0].TLS != c.tls || ms[0].User != c.opts["username"] {
				t.Fatalf("mails = %+v", ms)
			}
			h, body := ms[0].Parse(t)
			if h.Get("From") != `"Example ID" <no-reply@example.com>` || h.Get("Message-ID") != "<ntf_1@example.com>" ||
				h.Get("Auto-Submitted") != "auto-generated" || h.Get("Date") == "" {
				t.Fatalf("headers = %v", h)
			}
			for _, want := range []string{"123456", "https://id.example.com/login/email#token=tok-en_1\n", "2026-12-28 18:10 UTC", "id.example.com"} {
				if !strings.Contains(body, want) {
					t.Errorf("body has no %q:\n%s", want, body)
				}
			}
			if got := ms[0].Subject(t); got != "Your sign-in code for id.example.com" {
				t.Errorf("subject = %q", got)
			}
		})
	}
}

// STARTTLS を外された（中間者に消された）接続と、信頼できない証明書のサーバーには、認証情報も本文も渡さない。
func TestRequiresTLS(t *testing.T) {
	t.Setenv("T_SMTP", "pw")
	x, d := magicLink()
	stripped := (&smtptest.Server{NoStartTLS: true, Auth: "PLAIN", User: "u", Password: "pw"}).Start(t)
	n := notifier(t, stripped, map[string]string{"username": "u", "password_env": "T_SMTP"})
	if err := n.Deliver(context.Background(), x, d); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
	untrusted := (&smtptest.Server{}).Start(t)
	other := (&smtptest.Server{}).Start(t)
	other.Host, other.Port = untrusted.Host, untrusted.Port // CA だけ別のもの
	if err := notifier(t, other, nil).Deliver(context.Background(), x, d); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if len(stripped.Mails())+len(untrusted.Mails()) != 0 {
		t.Fatal("mail sent")
	}
}

// 応答は「捨てる」「この通知だけ後で」「送り先の障害」に分け、エラーに宛先とサーバーの文を入れない。
func TestErrors(t *testing.T) {
	for _, c := range []struct {
		cmd, reply string
		want       error // nil なら送り先の障害
	}{
		{"RCPT", "550 no such user pat@example.com", port.ErrDeliveryRejected},
		{"RCPT", "451 greylisted pat@example.com", port.ErrDeliveryDeferred},
		{"RCPT", "530 authentication required", nil},
		{"END", "554 rejected pat@example.com", port.ErrDeliveryRejected},
		{"END", "452 later", port.ErrDeliveryDeferred},
		{"RCPT", "421 closing pat@example.com", nil},
		{"MAIL", "550 sender not verified", nil},
	} {
		s := (&smtptest.Server{}).Start(t)
		s.SetReply(c.cmd, c.reply)
		x, d := magicLink()
		err := notifier(t, s, nil).Deliver(context.Background(), x, d)
		if err == nil {
			t.Fatalf("%+v: no error", c)
		}
		rejected, deferred := errors.Is(err, port.ErrDeliveryRejected), errors.Is(err, port.ErrDeliveryDeferred)
		if rejected != (c.want == port.ErrDeliveryRejected) || deferred != (c.want == port.ErrDeliveryDeferred) {
			t.Errorf("%+v: err = %v", c, err)
		}
		if strings.Contains(err.Error(), "pat@") {
			t.Errorf("%+v: the error leaks the address: %v", c, err)
		}
	}
}

func TestAuthFailureIsNotPerMessage(t *testing.T) {
	t.Setenv("T_SMTP", "wrong")
	s := (&smtptest.Server{Auth: "PLAIN", User: "u", Password: "pw"}).Start(t)
	x, d := magicLink()
	err := notifier(t, s, map[string]string{"username": "u", "password_env": "T_SMTP"}).Deliver(context.Background(), x, d)
	if err == nil || errors.Is(err, port.ErrDeliveryRejected) || errors.Is(err, port.ErrDeliveryDeferred) || !strings.Contains(err.Error(), "535") {
		t.Fatalf("err = %v", err)
	}
}

// 応答しないサーバーでは、期限か取り消しで戻る。
func TestSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	s := (&smtptest.Server{}).Start(t)
	s.Host, s.Port, _ = net.SplitHostPort(l.Addr().String())
	x, d := magicLink()
	begin := time.Now()
	if err := notifier(t, s, map[string]string{"timeout": "100ms"}).Deliver(context.Background(), x, d); err == nil {
		t.Fatal("no error")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := notifier(t, s, nil).Deliver(ctx, x, d); err == nil {
		t.Fatal("no error")
	}
	if e := time.Since(begin); e > 3*time.Second {
		t.Fatalf("took %v", e)
	}
}

func TestRecipients(t *testing.T) {
	x, d := magicLink()
	s := (&smtptest.Server{}).Start(t)
	n := notifier(t, s, nil)
	for _, bad := range []string{"", "pat", "a@example.com\r\nBcc: b@example.com", "a@example.com, b@example.com", "P <p@example.com>", "パット@example.com"} {
		d.To = bad
		if err := n.Deliver(context.Background(), x, d); !errors.Is(err, port.ErrDeliveryRejected) {
			t.Errorf("%q: err = %v", bad, err)
		}
	}
	if len(s.Mails()) != 0 {
		t.Fatal("mail sent")
	}
	utf8 := (&smtptest.Server{UTF8: true}).Start(t)
	d.To = "パット@example.com"
	if err := notifier(t, utf8, nil).Deliver(context.Background(), x, d); err != nil || len(utf8.Mails()) != 1 {
		t.Fatalf("SMTPUTF8: %v", err)
	}
}

// 種類とコード・トークンの有無ごとのリンク。
func TestLinks(t *testing.T) {
	s := (&smtptest.Server{}).Start(t)
	n := notifier(t, s, map[string]string{"link_org_invitation": "https://app.example.com/invite#token={token}", "link_account_recovery": "{issuer}/recover#t={token}"})
	iss := "https://id.example.com/realms/acme"
	for _, c := range []struct {
		x    port.Notification
		iss  string
		want string
	}{
		{port.Notification{Type: "magic_link"}, iss, iss + "/login/email#token=a.b"},
		{port.Notification{Type: "email_verification"}, iss, iss + "/login/email#token=a.b"},
		{port.Notification{Type: "email_verification", UserID: "usr_1"}, iss, ""}, // メールの追加はコードだけ
		{port.Notification{Type: "magic_link"}, "", ""},                           // public_url が無い
		{port.Notification{Type: "org_invitation"}, "", "https://app.example.com/invite#token=a.b"},
		{port.Notification{Type: "account_recovery"}, iss, iss + "/recover#t=a.b"},
		{port.Notification{Type: "lock_release"}, iss, ""},
		{port.Notification{Type: "new_device_login"}, iss, ""},
	} {
		if got := n.link(c.x, port.Delivery{Token: "a.b", Issuer: c.iss}); got != c.want {
			t.Errorf("%+v: %q, want %q", c.x, got, c.want)
		}
	}
	off := notifier(t, s, map[string]string{"link_magic_link": "none"})
	if got := off.link(port.Notification{Type: "magic_link"}, port.Delivery{Token: "a", Issuer: iss}); got != "" {
		t.Errorf("none: %q", got)
	}
	// リンクが要るのに設定が無ければ、使えないメールを送らずに捨てる。
	err := n.Deliver(context.Background(), port.Notification{ID: "ntf_1", Type: "lock_release"}, port.Delivery{To: to, Token: "a"})
	if !errors.Is(err, port.ErrDeliveryRejected) || len(s.Mails()) != 0 {
		t.Fatalf("err = %v", err)
	}
}

// 組み込みの文面は、全種類が日本語と英語にあり、コードとリンクを落とさない。
func TestBuiltinTemplates(t *testing.T) {
	ts, err := loadTemplates("")
	if err != nil {
		t.Fatal(err)
	}
	for k := range ts {
		typ, l, _ := strings.Cut(k, ".")
		if _, ok := ts[typ+"."+map[string]string{"en": "ja", "ja": "en"}[l]]; !ok {
			t.Errorf("%s has no counterpart", k)
		}
		subject, text, _, err := ts[k].render(data{Product: "PRODUCT", Code: "CODE", Link: "LINK", ExpiresAt: "EXPIRES"})
		if err != nil || !strings.Contains(subject, "PRODUCT") || strings.Contains(subject, "CODE") {
			t.Errorf("%s: subject %q, %v", k, subject, err)
		}
		def, linked := linkTypes[typ]
		if linked && (!strings.Contains(text, "LINK") || !strings.Contains(text, "EXPIRES")) {
			t.Errorf("%s: no link or expiry:\n%s", k, text)
		}
		if (def != "" || typ == "account_recovery") && !strings.Contains(text, "CODE") {
			t.Errorf("%s: no code:\n%s", k, text)
		}
	}
}

func TestLocaleAndOverrides(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("magic_link.fr.txt", "Subject: Code {{.Code}}\n\nBonjour {{.Code}}\n")
	write("magic_link.fr.html", "<p>{{.Code}} {{.Org}}</p>")
	s := (&smtptest.Server{}).Start(t)
	n := notifier(t, s, map[string]string{"template_dir": dir, "locale": "ja", "product_name": "例の\r\nサービス"})
	x, d := magicLink()
	d.OrgName = "<b>"
	for _, l := range []string{"fr-CA", "ja-JP", "en", "de", ""} {
		x.Locale = l
		if err := n.Deliver(context.Background(), x, d); err != nil {
			t.Fatal(err)
		}
	}
	ms := s.Mails()
	for i, want := range []string{"Code 123456", "例の サービス のログインのコード", "Your sign-in code for 例の サービス", "例の サービス のログインのコード", "例の サービス のログインのコード"} {
		if got := ms[i].Subject(t); got != want {
			t.Errorf("%d: subject = %q, want %q", i, got, want)
		}
	}
	h, _ := ms[0].Parse(t)
	if !strings.HasPrefix(h.Get("Content-Type"), "multipart/alternative") || !strings.Contains(string(ms[0].Raw), "&lt;b&gt;") ||
		!strings.Contains(string(ms[0].Raw), "Bonjour 123456") {
		t.Errorf("html mail:\n%s", ms[0].Raw)
	}

	for name, src := range map[string]string{"magic_link.en.txt": "no subject", "x.txt": "", "magic_link.de.txt": "Subject: x\n\n{{.Nope}}", "account_exists.en.html": "x"} {
		dir = t.TempDir()
		write(name, src)
		if _, err := loadTemplates(dir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Org の名前は、招待のメールでリンクに見える形では載せない。
func TestSafeName(t *testing.T) {
	for in, want := range map[string]string{
		"Acme Inc.": "Acme Inc.", "例の会社": "例の会社", "a\r\nb\u202ec": "a b c", "Win at evil.example": "", "https://evil": "", "a@b": "", "": "",
		strings.Repeat("あ", 61): strings.Repeat("あ", 60) + "…",
	} {
		if got := safeName(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestConfigErrors(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{"host": "smtp.example.com", "from": "a@example.com"}
	}
	if _, err := fromPlugin(plugin.Config{Options: base()}); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"host": "smtp.example.com:587", "from": "nobody", "tls": "none", "port": "0", "timeout": "2m", "locale": "fr", "username": "u", "password_env": "NOPE",
		"timezone": "Nowhere/None", "account_url": "http://example.com", "reply_to": "x", "ca_file": "/nonexistent", "template_dir": "/nonexistent", "hots": "x",
		"link_magic_link": "https://app.example.com/x?token={token}", "link_org_invitation": "none", "link_lock_release": "http://a.example/#{token}",
		"link_device_block_release": "https://a.example/{issuer}#{token}", "link_new_device_login": "https://a.example/#{token}",
	} {
		o := base()
		o[k] = v
		if _, err := fromPlugin(plugin.Config{Options: o}); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	o := base()
	o["tls"] = "none"
	if _, err := fromPlugin(plugin.Config{Options: o, Dev: true}); err != nil {
		t.Errorf("tls=none in development mode: %v", err)
	}
}
