package password_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/imohiyoko/iam/authn/method/methodtest"
	password "github.com/imohiyoko/iam/authn/method/password"
	"github.com/imohiyoko/iam/shared/errs"
	"github.com/imohiyoko/iam/shared/port"
)

// 他の実装（Python の hashlib・passlib・bcrypt・argon2-cffi）で作ったハッシュ。
const (
	foreignPassword = "correct horse battery staple"
	foreignSalt     = "MDEyMzQ1Njc4OWFiY2RlZg"
)

var foreignHashes = map[string][2]string{ // 名前 → ハッシュ、方式
	"bcrypt 2b": {"$2b$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6", "bcrypt"},
	"bcrypt 2a": {"$2a$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6", "bcrypt"},
	"bcrypt 2y": {"$2y$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6", "bcrypt"},
	"argon2i":   {"$argon2i$v=19$m=64,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$tTEGqyzWgE8XeFIcVmGNBy2ro7tX1aVB4Lm/p52JsIo", "argon2i"},
	"argon2id":  {"$argon2id$v=19$m=64,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$gAwJW5vx5itn2V9KHlEUjyUCrpDYgKyQf0gMaHGx1h4", "argon2id"},
	"passlib":   {"$pbkdf2-sha256$1000$MDEyMzQ1Njc4OWFiY2RlZg$yqSq2SygY1sB4EcH9f2FG0JTMES.wqLsOT5YmiRBplI", "pbkdf2-sha256"},
	"pbkdf2 sha1": {"$pbkdf2$i=1000$" + foreignSalt + "$wmIXv0mv7iouqkc9CKjRvCX21ppxie1kqc0WMgmDj0o+97VK8UW9s9Quxr8AjR3iqH5sGSrNnbDLUPu+/v6crg==",
		"pbkdf2-sha1"},
	"pbkdf2 sha256": {"$pbkdf2-sha256$i=1000,l=64$" + foreignSalt + "$yqSq2SygY1sB4EcH9f2FG0JTMES+wqLsOT5YmiRBplLYbawB4lwjdPCI3Ns1d3pRT9/+PGa1sFXN8qwjZx9S8g",
		"pbkdf2-sha256"},
	"pbkdf2 sha512": {"$pbkdf2-sha512$i=1000$" + foreignSalt + "$5bTW2oeyDJyGJPcmEr+mRDE11ghpozWrDGnSNhRXo2ZCu0KHRDiUMAVEGzLJC+oDhRoeIja9J1iLIv9ptDJMfQ",
		"pbkdf2-sha512"},
	"scrypt": {"$scrypt$ln=10,r=8,p=1$" + foreignSalt + "$7AnzIswxwEinpwz+ntydndYfVHPvOACmX9Vvo8hO1qM", "scrypt"},
}

func foreignEnv(t *testing.T, hash string) (*methodtest.Store, func(pw string) error) {
	t.Helper()
	m, s := &password.Method{Params: fast}, &methodtest.Store{}
	if _, err := s.Create(context.Background(), "usr_1", "", raw(t, password.Data{Hash: hash})); err != nil {
		t.Fatal(err)
	}
	e := port.MethodEnv{RealmID: "rlm_1", Usage: port.UsageFirstFactor, Credentials: s, Now: time.Now(),
		Users: &users{m: map[string]string{"alice@example.com": "usr_1"}}}
	return s, func(pw string) error {
		_, err := m.Complete(context.Background(), e, port.MethodRequest{Payload: raw(t, map[string]string{"email": "alice@example.com", "password": pw})})
		return err
	}
}

// 移したハッシュでログインでき、違うパスワードでは入れず、成功したら argon2id に作り直す（ADR 0154）。
func TestForeignHashLogin(t *testing.T) {
	for name, c := range foreignHashes {
		t.Run(name, func(t *testing.T) {
			if alg, err := password.CheckImport(c[0]); err != nil || alg != c[1] {
				t.Fatalf("CheckImport = %q, %v", alg, err)
			}
			s, login := foreignEnv(t, c[0])
			if err := login(foreignPassword + "x"); !errors.Is(err, errs.AuthenticationFailed) {
				t.Fatalf("wrong password = %v", err)
			}
			if h, _ := password.HashOf(s.Creds[0]); h != c[0] {
				t.Fatal("rehashed after a failed login")
			}
			for range 2 { // 2 回目は作り直したハッシュで
				if err := login(foreignPassword); err != nil {
					t.Fatal(err)
				}
				if h, _ := password.HashOf(s.Creds[0]); !strings.HasPrefix(h, "$argon2id$v=19$m=8,t=1,p=1$") {
					t.Fatalf("not rehashed: %s", h)
				}
			}
			if err := login(foreignPassword + "x"); !errors.Is(err, errs.AuthenticationFailed) {
				t.Fatalf("wrong password after rehash = %v", err)
			}
		})
	}
}

// 前の基盤は入力を正規化せずにハッシュにしている。正規化で変わるパスワードでも入れて、作り直した後は正規化して比べる。
func TestForeignHashOfUnnormalizedPassword(t *testing.T) {
	const pw = "cafe\u0301 passphrase \u2460"
	s, login := foreignEnv(t, "$2b$04$rdPVRkVXIVzPiRN3HbB3FOxt9jRl557owjhIr5MTlyw647I/deQT.")
	if err := login(password.Normalize(pw)); !errors.Is(err, errs.AuthenticationFailed) {
		t.Fatalf("normalized input before migration = %v", err)
	}
	if err := login(pw); err != nil {
		t.Fatal(err)
	}
	if h, _ := password.HashOf(s.Creds[0]); !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("not rehashed: %s", h)
	}
	for _, in := range []string{pw, password.Normalize(pw)} {
		if err := login(in); err != nil {
			t.Fatalf("after rehash: %v", err)
		}
	}
}

// bcrypt は先頭の 72 バイトだけを見る。前の基盤で通っていた長いパスワードが、誤り（ErrPasswordTooLong など）にならない。
func TestBcryptLongPassword(t *testing.T) {
	s, login := foreignEnv(t, "$2b$04$QGYXyDmRZjMy6e63t05KduVSiDqndjLT/vmhQseMbG0u8t7Qesz0m")
	if err := login(strings.Repeat("x", 71)); !errors.Is(err, errs.AuthenticationFailed) {
		t.Fatalf("71 bytes = %v", err)
	}
	if err := login(strings.Repeat("x", 80)); err != nil {
		t.Fatalf("80 bytes = %v", err)
	}
	// 73 バイト目からは確かめていないので、その入力で作り直さない（打ち間違いが正しいパスワードにならない）。
	if h, _ := password.HashOf(s.Creds[0]); !strings.HasPrefix(h, "$2b$") {
		t.Fatalf("rehashed from a truncated input: %s", h)
	}
	if err := login(strings.Repeat("x", 72)); err != nil {
		t.Fatalf("72 bytes = %v", err)
	}
	if h, _ := password.HashOf(s.Creds[0]); !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("not rehashed: %s", h)
	}
}

// 移したパスワードも、本人が今のパスワードとして示して変えられる。
func TestChangeForeignPassword(t *testing.T) {
	s, _ := foreignEnv(t, foreignHashes["bcrypt 2b"][0])
	m, e := &password.Method{Params: fast}, enrollEnv(s)
	if err := set(t, m, e, map[string]string{"password": good, "current_password": "wrong"}); !errors.Is(err, password.ErrCurrentPassword) {
		t.Fatalf("wrong current = %v", err)
	}
	if err := set(t, m, e, map[string]string{"password": good, "current_password": foreignPassword}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckImportRejects(t *testing.T) {
	key := "yqSq2SygY1sB4EcH9f2FG0JTMES+wqLsOT5YmiRBplI"
	tail := "$" + foreignSalt + "$" + key
	for name, h := range map[string]string{
		"empty":               "",
		"plain":               "password",
		"md5":                 "5f4dcc3b5aa765d61d8327deb882cf99",
		"md5crypt":            "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/",
		"sha512crypt":         "$6$saltsalt$abcdef",
		"bcrypt 2x":           "$2x$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6",
		"bcrypt cost":         "$2b$15$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6",
		"bcrypt low cost":     "$2b$03$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6",
		"bcrypt short":        "$2b$04$jj/rDQkWWWpn",
		"bcrypt newline":      "$2b$04$jj/rDQkWWWpn/YQuN0nqOui1MTYupS4DBHp3rt0hhKjG5uskwiXT6\n",
		"pbkdf2 few":          "$pbkdf2-sha256$i=999" + tail,
		"pbkdf2 many":         "$pbkdf2-sha256$i=2000001" + tail,
		"pbkdf2 huge":         "$pbkdf2-sha256$i=99999999999999999999" + tail,
		"pbkdf2 negative":     "$pbkdf2-sha256$i=-1000" + tail,
		"pbkdf2 wrong length": "$pbkdf2-sha256$i=1000,l=20" + tail,
		"pbkdf2 md5":          "$pbkdf2-md5$i=1000" + tail,
		"pbkdf2 no salt":      "$pbkdf2-sha256$i=1000$$" + key,
		"pbkdf2 short key":    "$pbkdf2-sha256$i=1000$" + foreignSalt + "$AAAA",
		"pbkdf2 bad base64":   "$pbkdf2-sha256$i=1000$" + foreignSalt + "$!!!!" + key,
		"pbkdf2 extra":        "$pbkdf2-sha256$i=1000" + tail + "$x",
		"scrypt weak":         "$scrypt$ln=9,r=8,p=1" + tail,
		"scrypt memory":       "$scrypt$ln=20,r=8,p=1" + tail,
		"scrypt work":         "$scrypt$ln=17,r=8,p=64" + tail,
		"scrypt zero":         "$scrypt$ln=10,r=0,p=1" + tail,
		"scrypt order":        "$scrypt$r=8,ln=10,p=1" + tail,
		"argon2d":             "$argon2d$v=19$m=64,t=2,p=1" + tail,
		"argon2 old version":  "$argon2id$v=16$m=64,t=2,p=1" + tail,
		"argon2 memory":       "$argon2id$v=19$m=1048576,t=2,p=1" + tail,
		"argon2 keyid":        "$argon2id$v=19$m=64,t=2,p=1,keyid=AAAA" + tail,
		"argon2i keyid":       "$argon2i$v=19$m=64,t=2,p=1,keyid=AAAA" + tail,
		"argon2 passes":       "$argon2i$v=19$m=64,t=100,p=1" + tail,
		"too long":            "$pbkdf2-sha256$i=1000$" + strings.Repeat("A", 2000) + "$" + key,
	} {
		if alg, err := password.CheckImport(h); !errors.Is(err, password.ErrHashUnsupported) || alg != "" {
			t.Errorf("%s: %q, %v", name, alg, err)
		}
	}
}

func FuzzCheckImport(f *testing.F) {
	for _, c := range foreignHashes {
		f.Add(c[0])
	}
	f.Fuzz(func(t *testing.T, h string) {
		if alg, err := password.CheckImport(h); (err == nil) != (alg != "") {
			t.Fatalf("%q: %q, %v", h, alg, err)
		}
	})
}
