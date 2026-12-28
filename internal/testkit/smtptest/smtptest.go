// Package smtptest はテスト用の SMTP サーバー。受け取ったメールを覚え、応答を差し替えられる。
package smtptest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"
)

// Mail は受け取ったメール。
type Mail struct {
	From, To string
	TLS      bool
	User     string // 認証したユーザー名
	Raw      []byte
}

// Parse はヘッダーと、text/plain の本文（復号したもの）を返す。
func (m Mail) Parse(t testing.TB) (mail.Header, string) {
	t.Helper()
	p, err := mail.ReadMessage(strings.NewReader(string(m.Raw)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(quotedprintable.NewReader(p.Body))
	if err != nil {
		t.Fatal(err)
	}
	return p.Header, strings.ReplaceAll(string(b), "\r\n", "\n")
}

// Subject は復号した件名を返す。
func (m Mail) Subject(t testing.TB) string {
	t.Helper()
	h, _ := m.Parse(t)
	s, err := new(mime.WordDecoder).DecodeHeader(h.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Server はテスト用の SMTP サーバー。項目は Start の前に決める（Reply だけは SetReply で変えられる）。
type Server struct {
	// Implicit は接続の最初から TLS にする。NoStartTLS は STARTTLS を出さない。
	Implicit, NoStartTLS bool
	// Auth は EHLO で出す認証方式（例 "PLAIN LOGIN"）。User と Password を確かめる。
	Auth, User, Password string
	UTF8                 bool

	Host, Port string
	// CA はサーバー証明書（自己署名）の PEM。
	CA []byte

	mu    sync.Mutex
	mails []Mail
	conns int
	reply map[string]string
	tls   *tls.Config
}

// Start は 127.0.0.1 で待ち受ける。テストの終わりに止める。
func (s *Server) Start(t testing.TB) *Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "smtptest"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s.CA = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	s.tls = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s.Host, s.Port, _ = net.SplitHostPort(l.Addr().String())
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// SetReply は cmd（MAIL・RCPT・DATA・END（本文の後）・AUTH）への応答を差し替える。空なら元に戻す。
func (s *Server) SetReply(cmd, reply string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reply == nil {
		s.reply = map[string]string{}
	}
	s.reply[cmd] = reply
}

// Mails は受け取ったメール。
func (s *Server) Mails() []Mail {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Mail(nil), s.mails...)
}

// Conns はこれまでの接続の数。
func (s *Server) Conns() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns
}

func (s *Server) override(cmd string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reply[cmd]
}

func (s *Server) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	s.mu.Lock()
	s.conns++
	s.mu.Unlock()
	secure := s.Implicit
	if s.Implicit {
		c = tls.Server(c, s.tls)
	}
	tp := textproto.NewReader(bufio.NewReader(c))
	say := func(l string) { _, _ = io.WriteString(c, l+"\r\n") }
	b64 := func(v string) string { b, _ := base64.StdEncoding.DecodeString(v); return string(b) }
	say("220 smtptest")
	var m Mail
	user := ""
	for {
		line, err := tp.ReadLine()
		if err != nil {
			return
		}
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)
		if r := s.override(cmd); r != "" {
			say(r)
			continue
		}
		switch cmd {
		case "EHLO":
			say("250-smtptest")
			if !secure && !s.NoStartTLS {
				say("250-STARTTLS")
			}
			if s.Auth != "" {
				say("250-AUTH " + s.Auth)
			}
			if s.UTF8 {
				say("250-SMTPUTF8")
			}
			say("250 8BITMIME")
		case "STARTTLS":
			say("220 go")
			c = tls.Server(c, s.tls)
			tp, secure = textproto.NewReader(bufio.NewReader(c)), true
		case "AUTH":
			mech, initial, _ := strings.Cut(arg, " ")
			var u, p string
			if mech == "PLAIN" {
				if f := strings.Split(b64(initial), "\x00"); len(f) == 3 {
					u, p = f[1], f[2]
				}
			} else {
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				l, _ := tp.ReadLine()
				say("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				l2, _ := tp.ReadLine()
				u, p = b64(l), b64(l2)
			}
			if u != s.User || p != s.Password {
				say("535 bad credentials")
				continue
			}
			user = u
			say("235 ok")
		case "MAIL":
			m = Mail{From: addr(arg), TLS: secure, User: user}
			say("250 ok")
		case "RCPT":
			m.To = addr(arg)
			say("250 ok")
		case "DATA":
			say("354 go")
			b, err := tp.ReadDotBytes()
			if err != nil {
				return
			}
			if r := s.override("END"); r != "" {
				say(r)
				continue
			}
			m.Raw = b
			s.mu.Lock()
			s.mails = append(s.mails, m)
			s.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("502 what")
		}
	}
}

func addr(arg string) string {
	_, a, _ := strings.Cut(arg, "<")
	a, _, _ = strings.Cut(a, ">")
	return a
}
