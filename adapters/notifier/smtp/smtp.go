// Package smtp は通知のメールを組み立てて SMTP サーバーに直接渡す Notifier（ADR 0156）。
//
// 送信サーバー（Postfix・SES・SendGrid などの submission）に渡すだけで、宛先の MX には配送しない。文面は組み込みの
// 日本語・英語のテンプレートで、template_dir のファイルで差し替えられる（templates.go）。
//
// 設定（notifier の項目。値は文字列）：
//
//	host          送信サーバーのホスト名（必須）
//	port          ポート（省略時は tls に合わせて 587 か 465、none なら 25）
//	tls           starttls（既定。STARTTLS できなければ送らない）/ implicit / none（ループバック宛てか開発モードだけ）
//	ca_file       サーバー証明書の CA（PEM。省略時は OS のもの）
//	username      認証のユーザー名（任意）
//	password_env  認証のパスワードを持つ環境変数の名前（username があれば必須。読んだ後に消す）
//	from          差出人（必須。"Example <no-reply@example.com>" の形も可）
//	reply_to      返信先（任意）
//	helo          EHLO で名乗る名前（既定 localhost）
//	timeout       1通の送信の上限（既定 30 秒、60 秒以下）
//	product_name  文面に出すサービスの名前（省略時は issuer のホスト名）
//	locale        本人の言語が分からないときの言語（既定 en）
//	timezone      文面の期限のタイムゾーン（既定 UTC）
//	template_dir  文面の差し替えのディレクトリ（任意）
//	account_url   知らせのメールに載せる、本人のアカウントの画面の URL（任意）
//	link_<種類>   リンクの URL。{token} をフラグメントに置き、先頭に {issuer} を使える。none ならコードだけを送る
package smtp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	netsmtp "net/smtp"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/imohiyoko/iam/shared/clock"
	"github.com/imohiyoko/iam/shared/plugin"
	"github.com/imohiyoko/iam/shared/port"
)

// TLS の使い方。
const (
	TLSStartTLS = "starttls"
	TLSImplicit = "implicit"
	TLSNone     = "none"
)

func init() {
	plugin.RegisterNotifier("smtp", func(_ context.Context, cfg plugin.Config) (port.Notifier, error) { return fromPlugin(cfg) })
}

func fromPlugin(cfg plugin.Config) (*Notifier, error) {
	allowed := []string{"host", "port", "tls", "ca_file", "username", "password_env", "from", "reply_to", "helo", "timeout",
		"product_name", "locale", "timezone", "template_dir", "account_url"}
	links := map[string]string{}
	for typ := range linkTypes {
		k := "link_" + typ
		allowed = append(allowed, k)
		if v := cfg.Option(k, ""); v != "" {
			links[typ] = v
		}
	}
	if err := cfg.CheckOptions(allowed...); err != nil {
		return nil, err
	}
	c := Config{
		Host: cfg.Option("host", ""), Port: cfg.Option("port", ""), TLS: cfg.Option("tls", TLSStartTLS), Username: cfg.Option("username", ""),
		From: cfg.Option("from", ""), ReplyTo: cfg.Option("reply_to", ""), Helo: cfg.Option("helo", "localhost"), Timeout: 30 * time.Second,
		ProductName: cfg.Option("product_name", ""), Locale: cfg.Option("locale", "en"), TemplateDir: cfg.Option("template_dir", ""),
		AccountURL: cfg.Option("account_url", ""), Links: links, Dev: cfg.Dev, Clock: cfg.Clock, Log: cfg.Logger,
	}
	var err error
	if c.Timezone, err = time.LoadLocation(cfg.Option("timezone", "UTC")); err != nil {
		return nil, fmt.Errorf("notifier smtp: invalid timezone: %w", err)
	}
	if v := cfg.Option("timeout", ""); v != "" {
		if c.Timeout, err = time.ParseDuration(v); err != nil || c.Timeout <= 0 || c.Timeout > time.Minute {
			return nil, fmt.Errorf("notifier smtp: invalid timeout %q (up to 60s)", v)
		}
	}
	if f := cfg.Option("ca_file", ""); f != "" {
		pem, err := os.ReadFile(f) // #nosec G304 -- 場所は運用者が設定する
		if err != nil {
			return nil, fmt.Errorf("notifier smtp: ca_file: %w", err)
		}
		c.RootCAs = x509.NewCertPool()
		if !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("notifier smtp: ca_file has no certificates")
		}
	}
	env := cfg.Option("password_env", "")
	if (c.Username == "") != (env == "") {
		return nil, errors.New("notifier smtp: username and password_env must be set together")
	}
	if env != "" {
		if c.Password = os.Getenv(env); c.Password == "" {
			return nil, errors.New("notifier smtp: password_env must name an environment variable holding the password")
		}
		_ = os.Unsetenv(env)
	}
	return New(c)
}

// Config は SMTP の Notifier の設定。
type Config struct {
	Host, Port, TLS    string
	RootCAs            *x509.CertPool
	Username, Password string
	From, ReplyTo      string
	Helo               string
	Timeout            time.Duration

	ProductName, Locale     string
	Timezone                *time.Location
	TemplateDir, AccountURL string
	// Links は種類ごとのリンクの URL（パッケージの説明を参照）。
	Links map[string]string

	Dev   bool
	Clock clock.Clock
	Log   *slog.Logger
}

// Notifier は SMTP の Notifier（port.DirectNotifier）。
type Notifier struct {
	cfg       Config
	from      *mail.Address
	replyTo   *mail.Address
	templates templates
}

var _ port.DirectNotifier = (*Notifier)(nil)

// New は設定とテンプレートを確かめて Notifier を返す。サーバーにはつながない。
func New(c Config) (*Notifier, error) {
	if c.Host == "" || strings.ContainsAny(c.Host, " /@\r\n") || strings.Contains(c.Host, ":") && net.ParseIP(c.Host) == nil {
		return nil, errors.New("notifier smtp: host is required and must be a host name")
	}
	if c.TLS == "" {
		c.TLS = TLSStartTLS
	}
	def, ok := map[string]string{TLSStartTLS: "587", TLSImplicit: "465", TLSNone: "25"}[c.TLS]
	if !ok {
		return nil, fmt.Errorf("notifier smtp: tls must be starttls, implicit or none (got %q)", c.TLS)
	}
	// メールにはログインのコードが入る。平文では、同じ端末の中のサーバーにだけ渡す。
	if c.TLS == TLSNone && !c.Dev && !loopback(c.Host) {
		return nil, errors.New("notifier smtp: tls=none is only allowed for a loopback host or in development mode")
	}
	if c.Port == "" {
		c.Port = def
	}
	if n, err := strconv.ParseUint(c.Port, 10, 16); err != nil || n == 0 {
		return nil, fmt.Errorf("notifier smtp: invalid port %q", c.Port)
	}
	n := &Notifier{}
	var err error
	if n.from, err = mail.ParseAddress(c.From); err != nil {
		return nil, errors.New("notifier smtp: from must be an email address")
	}
	if c.ReplyTo != "" {
		if n.replyTo, err = mail.ParseAddress(c.ReplyTo); err != nil {
			return nil, errors.New("notifier smtp: reply_to must be an email address")
		}
	}
	if c.Helo == "" {
		c.Helo = "localhost"
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	if c.Timezone == nil {
		c.Timezone = time.UTC
	}
	if c.Clock == nil {
		c.Clock = clock.System{}
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.AccountURL != "" && !validURL(c.AccountURL, c.Dev) {
		return nil, errors.New("notifier smtp: account_url must be an https URL (http only in development mode)")
	}
	for typ, l := range c.Links {
		if err := checkLink(typ, l, c.Dev); err != nil {
			return nil, err
		}
	}
	if n.templates, err = loadTemplates(c.TemplateDir); err != nil {
		return nil, err
	}
	if c.Locale == "" {
		c.Locale = "en"
	}
	if !n.templates.hasLocale(c.Locale) {
		return nil, fmt.Errorf("notifier smtp: no templates for locale %q", c.Locale)
	}
	for _, typ := range tokenOnly {
		if c.Links[typ] == "" {
			c.Log.Warn("notifier smtp: this notification needs a link and will not be sent until it is configured", "type", typ, "option", "link_"+typ)
		}
	}
	n.cfg = c
	return n, nil
}

func loopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

// Notify は使わない。宛先と秘密を持たないので、IAM は Deliver を呼ぶ。
func (n *Notifier) Notify(context.Context, port.Notification) error {
	return errors.New("notifier smtp: needs direct delivery")
}

// Deliver は通知のメールを1通送る。エラーの文に、宛先とサーバーの応答の文（宛先を含みうる）を入れない。
func (n *Notifier) Deliver(ctx context.Context, x port.Notification, d port.Delivery) error {
	to, err := mail.ParseAddress(d.To)
	if err != nil || to.Address != d.To || strings.ContainsFunc(d.To, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("%w: invalid recipient", port.ErrDeliveryRejected)
	}
	msg, err := n.message(x, d)
	if err != nil {
		return err
	}
	return n.send(ctx, d.To, msg)
}

func (n *Notifier) send(ctx context.Context, to string, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, n.cfg.Timeout)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(n.cfg.Host, n.cfg.Port))
	if err != nil {
		return fmt.Errorf("notifier smtp: connect: %w", err)
	}
	defer func() { _ = raw.Close() }()
	// 期限と取り消しで、読み書きの途中でも接続を切る。
	defer context.AfterFunc(ctx, func() { _ = raw.Close() })()
	conn := raw
	tc := &tls.Config{ServerName: n.cfg.Host, RootCAs: n.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	if n.cfg.TLS == TLSImplicit {
		conn = tls.Client(conn, tc)
	}
	c, err := netsmtp.NewClient(conn, n.cfg.Host)
	if err != nil {
		return stage("greeting", err)
	}
	if err := c.Hello(n.cfg.Helo); err != nil {
		return stage("EHLO", err)
	}
	if n.cfg.TLS == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("notifier smtp: the server does not offer STARTTLS")
		}
		if err := c.StartTLS(tc); err != nil {
			return stage("STARTTLS", err)
		}
	}
	if n.cfg.Username != "" {
		_, mechs := c.Extension("AUTH")
		if err := c.Auth(n.auth(mechs)); err != nil {
			return stage("AUTH", err)
		}
	}
	if !ascii(to) {
		if ok, _ := c.Extension("SMTPUTF8"); !ok {
			return fmt.Errorf("%w: the server does not support SMTPUTF8", port.ErrDeliveryRejected)
		}
	}
	if err := c.Mail(n.from.Address); err != nil {
		return stage("MAIL", err)
	}
	if err := c.Rcpt(to); err != nil {
		return perMessage("RCPT", err)
	}
	w, err := c.Data()
	if err != nil {
		return perMessage("DATA", err)
	}
	if _, err := w.Write(msg); err != nil {
		return stage("DATA", err)
	}
	if err := w.Close(); err != nil {
		return perMessage("DATA", err)
	}
	// 受け取られた。QUIT の失敗で送り直さない。
	_ = c.Quit()
	return nil
}

// stage は送り先全体の障害。応答の文は宛先などを含みうるので、番号だけを残す。
func stage(name string, err error) error {
	if e, ok := errors.AsType[*textproto.Error](err); ok {
		return fmt.Errorf("notifier smtp: %s returned %d", name, e.Code)
	}
	return fmt.Errorf("notifier smtp: %s: %w", name, err)
}

// perMessage は宛先か本文への応答を分ける：5xx は届かない、4xx はこの通知だけ後で。サーバーの停止（421）と
// 認証の要求（530）、接続の切断は送り先全体の障害。
func perMessage(name string, err error) error {
	e, ok := errors.AsType[*textproto.Error](err)
	switch {
	case !ok || e.Code == 421 || e.Code == 530:
		return stage(name, err)
	case e.Code >= 500:
		return fmt.Errorf("%w: %s returned %d", port.ErrDeliveryRejected, name, e.Code)
	default:
		return fmt.Errorf("%w: %s returned %d", port.ErrDeliveryDeferred, name, e.Code)
	}
}

func ascii(s string) bool { return !strings.ContainsFunc(s, func(r rune) bool { return r > 0x7e }) }

// auth は PLAIN を使い、サーバーが LOGIN しか出さなければ LOGIN を使う。
func (n *Notifier) auth(mechs string) netsmtp.Auth {
	m := strings.Fields(strings.ToUpper(mechs))
	has := func(x string) bool {
		for _, v := range m {
			if v == x {
				return true
			}
		}
		return false
	}
	if has("LOGIN") && !has("PLAIN") {
		return &loginAuth{user: n.cfg.Username, password: n.cfg.Password}
	}
	return netsmtp.PlainAuth("", n.cfg.Username, n.cfg.Password, n.cfg.Host)
}

// loginAuth は AUTH LOGIN（net/smtp には無い）。PlainAuth と同じく、TLS かループバックでなければ送らない。
type loginAuth struct {
	user, password string
	step           int
}

func (a *loginAuth) Start(s *netsmtp.ServerInfo) (string, []byte, error) {
	if !s.TLS && !loopback(s.Name) {
		return "", nil, errors.New("unencrypted connection")
	}
	return "LOGIN", nil, nil
}

func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.step++
	switch a.step {
	case 1:
		return []byte(a.user), nil
	case 2:
		return []byte(a.password), nil
	}
	return nil, errors.New("unexpected AUTH LOGIN challenge")
}
