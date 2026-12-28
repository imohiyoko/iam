package smtp

import (
	"bytes"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/port"
)

const (
	// hostedLink はホスト型ログイン画面のリンク（要求したブラウザでだけ通る）。
	hostedLink = "{issuer}/login/email#token={token}"
	linkNone   = "none"
	// typeEmailVerification は新規登録（UserID なし）と、ログイン済みのメールの追加（UserID あり）の両方に使われる。
	typeEmailVerification = "email_verification"
)

// linkTypes はリンクを持つ種類と、既定の URL。
var linkTypes = map[string]string{
	typeEmailVerification: hostedLink, "magic_link": hostedLink,
	"account_recovery": "", "lock_release": "", "device_block_release": "", "org_invitation": "",
}

// tokenOnly はコードを持たず、リンクが無ければ意味の無い種類。iam に画面が無いので、link_<種類> の設定が要る。
var tokenOnly = []string{"org_invitation", "lock_release", "device_block_release"}

func validURL(s string, dev bool) bool {
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && u.User == nil && (u.Scheme == "https" || dev && u.Scheme == "http")
}

// checkLink はリンクの形を確かめる。トークンはフラグメントだけに置かせる（サーバーのログにも Referer にも残さない）。
func checkLink(typ, l string, dev bool) error {
	if l == linkNone && !slices.Contains(tokenOnly, typ) {
		return nil
	}
	before, frag, _ := strings.Cut(strings.Replace(l, "{issuer}", "https://issuer.invalid", 1), "#")
	if !validURL(before, dev) || strings.ContainsAny(before, "{}") || strings.Count(frag, "{token}") != 1 ||
		strings.Contains(l, "{issuer}") && !strings.HasPrefix(l, "{issuer}") {
		return fmt.Errorf("notifier smtp: link_%s must be an https URL with {token} once in the fragment (e.g. https://app.example.com/x#token={token})", typ)
	}
	return nil
}

// link はメールに載せるリンク。無ければ空。
func (n *Notifier) link(x port.Notification, d port.Delivery) string {
	l := n.cfg.Links[x.Type]
	if l == "" {
		l = linkTypes[x.Type]
	}
	// メールの追加は、ログイン済みの画面でコードを入れる。ログインのリンクでは終えられない。
	if x.Type == typeEmailVerification && x.UserID != "" {
		return ""
	}
	if d.Token == "" || l == "" || l == linkNone || strings.HasPrefix(l, "{issuer}") && !validURL(d.Issuer, n.cfg.Dev) {
		return ""
	}
	return strings.NewReplacer("{issuer}", strings.TrimSuffix(d.Issuer, "/"), "{token}", url.QueryEscape(d.Token)).Replace(l)
}

// data はテンプレートに渡す値。
type data struct {
	Product    string // サービスの名前
	Code       string // 確認コード（無ければ空）
	Link       string // リンク（無ければ空）
	Org        string // Org の名前（無いか、文面に載せられなければ空）
	AccountURL string // 本人のアカウントの画面（無ければ空）
	Category   string // 停止の種別（lock_release）
	ExpiresAt  string // コードとリンクの期限（"2006-01-02 15:04 MST"。無ければ空）
}

// message は RFC 5322 のメールを組み立てる。
func (n *Notifier) message(x port.Notification, d port.Delivery) ([]byte, error) {
	v := data{Product: n.cfg.ProductName, Code: d.Code, Link: n.link(x, d), Org: safeName(d.OrgName), AccountURL: n.cfg.AccountURL, Category: x.Category}
	if v.Product == "" {
		v.Product = "iam"
		if u, err := url.Parse(d.Issuer); err == nil && u.Hostname() != "" {
			v.Product = u.Hostname()
		}
	}
	if x.ExpiresAt != nil {
		v.ExpiresAt = x.ExpiresAt.In(n.cfg.Timezone).Format("2006-01-02 15:04 MST")
	}
	if v.Link == "" && slices.Contains(tokenOnly, x.Type) {
		return nil, fmt.Errorf("%w: link_%s is not configured", port.ErrDeliveryRejected, x.Type)
	}
	t, ok := n.templates.find(x.Type, x.Locale, n.cfg.Locale)
	if !ok {
		return nil, fmt.Errorf("%w: no template for %s", port.ErrDeliveryRejected, x.Type)
	}
	subject, text, html, err := t.render(v)
	if err != nil {
		return nil, fmt.Errorf("%w: template %s: %w", port.ErrDeliveryRejected, x.Type, err)
	}

	var b bytes.Buffer
	header := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	header("From", n.from.String())
	header("To", "<"+d.To+">")
	if n.replyTo != nil {
		header("Reply-To", n.replyTo.String())
	}
	header("Subject", mime.QEncoding.Encode("utf-8", subject))
	header("Date", n.cfg.Clock.Now().UTC().Format(time.RFC1123Z))
	// 通知の ID から決めるので、送り直しで2通届いても同じ Message-ID になる。
	header("Message-ID", "<"+x.ID+n.from.Address[strings.LastIndexByte(n.from.Address, '@'):]+">")
	header("Auto-Submitted", "auto-generated")
	header("X-Auto-Response-Suppress", "All")
	header("MIME-Version", "1.0")
	if html == "" {
		header("Content-Type", "text/plain; charset=utf-8")
		header("Content-Transfer-Encoding", "quoted-printable")
		b.WriteString("\r\n")
		if err := writeQP(&b, text); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	m := multipart.NewWriter(&b)
	header("Content-Type", `multipart/alternative; boundary="`+m.Boundary()+`"`)
	b.WriteString("\r\n")
	for _, p := range [][2]string{{"text/plain", text}, {"text/html", html}} {
		w, err := m.CreatePart(textproto.MIMEHeader{"Content-Type": {p[0] + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return nil, err
		}
		if err := writeQP(w, p[1]); err != nil {
			return nil, err
		}
	}
	if err := m.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func writeQP(w io.Writer, s string) error {
	q := quotedprintable.NewWriter(w)
	if _, err := io.WriteString(q, strings.ReplaceAll(s, "\n", "\r\n")); err != nil {
		return err
	}
	return q.Close()
}

var linkish = regexp.MustCompile(`[^\s.]\.[^\s.]|[/@\\]`)

// safeName は Org の管理者が決めた名前を、公式のメールに載せられる形にする。招待は誰にでも送れるので、URL や
// メールアドレスに見える名前（メールソフトがリンクにする）は載せない。
func safeName(s string) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f || !printable(r) }), " ")
	if linkish.MatchString(s) {
		return ""
	}
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60]) + "…"
	}
	return s
}
