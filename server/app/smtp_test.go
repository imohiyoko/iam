package app

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/adapters/notifier/smtp"
	"github.com/imohiyoko/iam/authn/device"
	"github.com/imohiyoko/iam/authn/notify"
	"github.com/imohiyoko/iam/authn/org"
	"github.com/imohiyoko/iam/authn/sessionbinding"
	"github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/internal/testkit/smtptest"
	"github.com/imohiyoko/iam/server/config"
	"github.com/imohiyoko/iam/shared/feature"
	"github.com/imohiyoko/iam/shared/port"
)

func newSMTPEnv(t *testing.T) (*loginEnv, *smtptest.Server) {
	t.Helper()
	s := (&smtptest.Server{NoStartTLS: true}).Start(t)
	return newLoginEnvDeps(t, func(c *config.Config) { c.Server.PublicURL = "https://id.example.com" }, feature.Registered(), func(d *Deps) {
		n, err := smtp.New(smtp.Config{Host: s.Host, Port: s.Port, TLS: smtp.TLSNone, From: "no-reply@example.com", Clock: d.Clock, Log: d.Logger,
			Links: map[string]string{"org_invitation": "https://app.example.com/invite#token={token}"}})
		if err != nil {
			t.Fatal(err)
		}
		d.Notifier = n
	}), s
}

func (l *loginEnv) lastMail(t *testing.T, s *smtptest.Server) (smtptest.Mail, string) {
	t.Helper()
	before := len(s.Mails())
	if _, err := l.a.notifier.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	ms := s.Mails()
	if len(ms) != before+1 {
		t.Fatalf("mails: %d → %d", before, len(ms))
	}
	_, body := ms[len(ms)-1].Parse(t)
	return ms[len(ms)-1], body
}

// 配信用のアプリ無しで、届いたメールのコードとリンクでログインと招待の受け入れができる（ADR 0154）。
func TestSMTPLoginAndInvitation(t *testing.T) {
	l, s := newSMTPEnv(t)
	login := func(email, lang, pattern, field string) string {
		t.Helper()
		w := l.do(t, l.a.PublicHandler(), "POST", "/v1/login/email:start", map[string]string{"email": email}, "Accept-Language", lang)
		var st map[string]string
		if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil || w.Code != 200 {
			t.Fatalf("start: %d %s", w.Code, w.Body)
		}
		m, body := l.lastMail(t, s)
		if m.To != email || strings.Contains(body, "確認コード") != (lang == "ja") {
			t.Fatalf("mail to %s:\n%s", m.To, body)
		}
		v := regexp.MustCompile(pattern).FindStringSubmatch(body)
		if v == nil {
			t.Fatalf("no %s in\n%s", pattern, body)
		}
		w = l.do(t, l.a.PublicHandler(), "POST", "/v1/login/email:verify", map[string]string{"flow_id": st["flow_id"], field: v[1]})
		if w.Code != 200 {
			t.Fatalf("verify: %d %s", w.Code, w.Body)
		}
		for _, c := range w.Result().Cookies() {
			if c.Name == sessionCookie {
				return c.Value
			}
		}
		t.Fatal("no session cookie")
		return ""
	}
	owner := login("owner@example.com", "ja", `確認コード：(\d{6})\n`, "code")
	sam := login("sam@example.com", "fr", `https://id\.example\.com/login/email#token=(\S+)\n`, "token")

	orgID := l.sharedOrg(t, owner, "Acme")
	if code, body := l.invite(t, owner, orgID, "sam@example.com", "member"); code != 201 {
		t.Fatalf("invite: %d %v", code, body)
	}
	_, body := l.lastMail(t, s)
	tok := regexp.MustCompile(`https://app\.example\.com/invite#token=(\S+)\n`).FindStringSubmatch(body)
	if tok == nil || !strings.Contains(body, `"Acme"`) {
		t.Fatalf("invitation:\n%s", body)
	}
	if code, out := l.accept(t, sam, tok[1]); code != 200 {
		t.Fatalf("accept: %d %v", code, out)
	}

	// 監査ログに結果を残し、宛先は残さない。
	sent := 0
	err := l.a.deps.Storage.Tx(context.Background(), func(ctx context.Context, tx port.Tx) error {
		ms, err := tx.Outbox().Pending(ctx, "audit", 1000)
		for _, m := range ms {
			if strings.Contains(string(m.Payload), `"notification.sent"`) {
				sent++
				if strings.Contains(string(m.Payload), "@example.com") {
					t.Errorf("address in the audit log: %s", m.Payload)
				}
			}
		}
		return err
	})
	if err != nil || sent != 3 {
		t.Fatalf("notification.sent = %d, %v", sent, err)
	}
}

// iam が出す通知の全種類に、組み込みの文面がある。種類を足したら、文面（templates/）とここに足す。
func TestSMTPTemplatesCoverEveryType(t *testing.T) {
	s := (&smtptest.Server{NoStartTLS: true}).Start(t)
	links := map[string]string{}
	for _, k := range []string{org.TypeInvitation, notify.TypeLockRelease, takeover.TypeDeviceBlockRelease} {
		links[k] = "https://app.example.com/#{token}"
	}
	n, err := smtp.New(smtp.Config{Host: s.Host, Port: s.Port, TLS: smtp.TLSNone, From: "no-reply@example.com", Links: links})
	if err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{
		notify.TypeEmailVerification, notify.TypeMagicLink, notify.TypeAccountRecovery, notify.TypeAccountRecovered, notify.TypeImpersonated,
		notify.TypeImpersonationRequested, notify.TypeImpersonationDisclosed, notify.TypeLockRelease, org.TypeInvitation,
		sessionbinding.TypeSuspiciousSession, takeover.TypeTakeoverReported, takeover.TypeDeviceBlockRelease, device.TypeNewDeviceLogin,
	} {
		if err := n.Deliver(context.Background(), port.Notification{ID: "ntf_1", Type: typ}, port.Delivery{To: "a@example.com", Token: "t"}); err != nil {
			t.Errorf("%s: %v", typ, err)
		}
	}
}
