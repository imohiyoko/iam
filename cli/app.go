// Package cli は利用者が端末からログインするための CLI（iam-cli）の中身（ADR 0151）。既にある公開 API と認可コードフローだけを
// 使い、サーバーに新しい入口を足さない。OS の保管庫・端末の入力・ブラウザ・ロックは cmd/iam-cli が渡す。
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"
)

// Prompt は本人への入力の求め。
type Prompt interface {
	// Secret は表示しない入力。
	Secret(ctx context.Context, label string) (string, error)
	Line(ctx context.Context, label string) (string, error)
	// UseStdin は、端末でなくても標準入力から1行ずつ読むようにする（-password-stdin）。
	UseStdin()
}

// App は CLI の1回の実行。
type App struct {
	Version string
	// Dir は設定の置き場所。
	Dir     string
	Keyring Secrets
	Prompt  Prompt
	// OpenBrowser は URL をブラウザで開く。nil なら URL を表示するだけ。
	OpenBrowser func(url string) error
	// Lock はほかの iam-cli と重ならないよう path をロックし、外す関数を返す。
	Lock           func(ctx context.Context, path string) (func(), error)
	Stdout, Stderr io.Writer
	Transport      http.RoundTripper
	Now            func() time.Time
}

const usage = `usage: iam-cli <command> [flags]

commands:
  profile set     -url <iam の URL> [-email <メール>] [-org <Org の ID>] [-client-id <ID>] [-resource <API の URI>]
                  [-scope "a b"] [-store keyring|file]
                                 ログイン先を登録する（指定したものだけ変える）
  profile list                   登録したログイン先を表示する
  profile remove                 ログアウトし、登録と預けた秘密を消す
  login           [-ask-password] [-no-save-password] [-password-stdin]
                                 メールアドレス・パスワード・ワンタイムコードでログインする
  login -browser                 ブラウザでログインする（passkey・会社の SSO など。-client-id の登録が要る）
  token           [-refresh]     サービスの API 向けのアクセストークンを標準出力に出す
  token -session                 iam 自身の API 向けのセッションのトークンを出す（本人の全操作ができる。扱いに注意）
  status                         ログインの状態を表示する
  logout          [-forget-password]
                                 ログアウトする
  version

どのコマンドも -profile <名前> でログイン先を選べる（既定は default）。
`

var errCanceled = errors.New("中断しました")

// errStore は秘密の置き場所の誤り。
type errStore struct{ err error }

func (e errStore) Error() string {
	return fmt.Sprintf("秘密の保管庫を使えません: %v\n保管庫の無い環境では iam-cli profile set -store file で、本人だけが読めるファイルにトークンを置けます（パスワードは置きません）", e.err)
}
func (e errStore) Unwrap() error { return e.err }

func storeError(err error) error { return errStore{err} }

func (a *App) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *App) info(format string, args ...any) { _, _ = fmt.Fprintf(a.Stderr, format, args...) }

// Run は args のコマンドを実行する。
func (a *App) Run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		a.info("%s", usage)
		return errors.New("コマンドを指定してください")
	}
	cmd, args := args[0], args[1:]
	if cmd == "profile" && len(args) > 0 {
		cmd, args = "profile "+args[0], args[1:]
	}
	fs := flag.NewFlagSet("iam-cli "+cmd, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	name := fs.String("profile", "default", "ログイン先の名前")
	parse := func() error {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("余分な引数があります: %s", strings.Join(fs.Args(), " "))
		}
		if !profileName.MatchString(*name) {
			return errors.New("-profile は英数字と . _ - の 64 文字までです")
		}
		return nil
	}
	switch cmd {
	case "help", "-h", "-help", "--help":
		_, err := io.WriteString(a.Stdout, usage)
		return err
	case "version":
		_, err := fmt.Fprintln(a.Stdout, a.Version)
		return err
	case "profile set":
		return a.profileSet(ctx, fs, name, parse)
	case "profile list":
		if err := parse(); err != nil {
			return err
		}
		return a.profileList()
	case "profile remove":
		if err := parse(); err != nil {
			return err
		}
		return a.withProfile(ctx, *name, func(p Profile) error { return a.profileRemove(ctx, *name, p) })
	case "login":
		var o loginOptions
		fs.BoolVar(&o.browser, "browser", false, "ブラウザでログインする")
		fs.BoolVar(&o.askPassword, "ask-password", false, "預けたパスワードを使わずに入力する")
		fs.BoolVar(&o.noSave, "no-save-password", false, "パスワードを保管庫に置かない")
		stdin := fs.Bool("password-stdin", false, "標準入力の1行目をパスワード、次の行をワンタイムコードとして読む")
		if err := parse(); err != nil {
			return err
		}
		if *stdin {
			a.Prompt.UseStdin()
			o.askPassword = true
		}
		return a.withProfile(ctx, *name, func(p Profile) error { return a.login(ctx, *name, p, o) })
	case "token":
		session := fs.Bool("session", false, "iam 自身の API 向けのセッションのトークンを出す")
		fresh := fs.Bool("refresh", false, "期限の前でも取り直す")
		if err := parse(); err != nil {
			return err
		}
		return a.withProfile(ctx, *name, func(p Profile) error { return a.printToken(ctx, *name, p, *session, *fresh) })
	case "status":
		if err := parse(); err != nil {
			return err
		}
		return a.withProfile(ctx, *name, func(p Profile) error { return a.status(ctx, *name, p) })
	case "logout":
		forget := fs.Bool("forget-password", false, "預けたパスワードも消す")
		if err := parse(); err != nil {
			return err
		}
		return a.withProfile(ctx, *name, func(p Profile) error {
			err := a.logout(ctx, *name, p)
			if *forget {
				err = errors.Join(err, a.vault(*name, p).delete(kindPassword))
			}
			return err
		})
	}
	a.info("%s", usage)
	return fmt.Errorf("知らないコマンドです: %s", cmd)
}

// withProfile はロックを取ってから登録を読む。リフレッシュトークンは1回限りで、2つの iam-cli が同じものを使うと、
// iam は盗まれたとみなして認可ごと失効させる（ADR 0066）。
func (a *App) withProfile(ctx context.Context, name string, fn func(Profile) error) error {
	return a.locked(ctx, name, func() error {
		p, err := a.profile(name)
		if err != nil {
			return err
		}
		return fn(p)
	})
}

func (a *App) locked(ctx context.Context, name string, fn func() error) error {
	unlock, err := a.Lock(ctx, filepath.Join(a.Dir, name+".lock"))
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

func (a *App) profileSet(ctx context.Context, fs *flag.FlagSet, name *string, parse func() error) error {
	var in Profile
	var scope string
	fs.StringVar(&in.URL, "url", "", "iam の公開 URL")
	fs.StringVar(&in.Email, "email", "", "メールアドレス")
	fs.StringVar(&in.Org, "org", "", "入る会社（Org）の ID")
	fs.StringVar(&in.ClientID, "client-id", "", "トークンを受け取る連携先（公開クライアント）の client_id")
	fs.StringVar(&in.Resource, "resource", "", "呼び出す API の URI（iam に登録したリソース）")
	fs.StringVar(&scope, "scope", "", "求めるスコープ（空白区切り）")
	fs.StringVar(&in.Store, "store", "", "秘密の置き場所（keyring か file）")
	if err := parse(); err != nil {
		return err
	}
	return a.locked(ctx, *name, func() error {
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		old, existed := c.Profiles[*name]
		p := old
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "url":
				p.URL = in.URL
			case "email":
				p.Email = in.Email
			case "org":
				p.Org = in.Org
			case "client-id":
				p.ClientID = in.ClientID
			case "resource":
				p.Resource = in.Resource
			case "scope":
				p.Scopes = strings.Fields(scope)
			case "store":
				p.Store = in.Store
			}
		})
		if err := p.validate(); err != nil {
			return err
		}
		// 相手・本人・置き場所・トークンの向き先が変わったら、前のログインを持ち越さない。
		if !existed {
			p.ID = random()
		} else if old.validate() == nil {
			moved := old.URL != p.URL || old.Email != p.Email || old.Store != p.Store
			if moved || old.Org != p.Org || old.ClientID != p.ClientID || old.Resource != p.Resource || strings.Join(old.Scopes, " ") != strings.Join(p.Scopes, " ") {
				err := a.logout(ctx, *name, old)
				_, kept := errors.AsType[errStore](err)
				if kept && !moved {
					// 手元に残ったトークンは前の Org・API に向いたもの。変えた後に使ってしまうので、登録を変えない。
					return err
				}
				if !kept && moved {
					kept = a.vault(*name, old).delete(allKinds...) != nil
				}
				if kept {
					a.info("前の置き場所（%s）を使えないので、前の秘密が残っているかもしれません（この登録からは使いません）\n", old.Store)
				} else if err != nil {
					a.info("%v\n", err)
				}
			}
			if moved {
				p.ID = random()
			}
		}
		if err := a.updateConfig(ctx, func(m map[string]Profile) { m[*name] = p }); err != nil {
			return err
		}
		a.info("プロファイル %s を登録しました\n", *name)
		return nil
	})
}

func (a *App) profileList() error {
	c, err := a.loadConfig()
	if err != nil {
		return err
	}
	for _, n := range sortedNames(c.Profiles) {
		p := c.Profiles[n]
		if _, err := fmt.Fprintf(a.Stdout, "%s\t%s\t%s\n", n, p.URL, p.Email); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) profileRemove(ctx context.Context, name string, p Profile) error {
	if err := a.logout(ctx, name, p); err != nil {
		a.info("%v\n", err)
	}
	if err := a.vault(name, p).delete(allKinds...); err != nil {
		return storeError(err)
	}
	if err := a.updateConfig(ctx, func(m map[string]Profile) { delete(m, name) }); err != nil {
		return err
	}
	a.info("プロファイル %s を消しました\n", name)
	return nil
}

func (a *App) printToken(ctx context.Context, name string, p Profile, session, fresh bool) error {
	v := a.vault(name, p)
	var token string
	if session {
		s, err := v.getTimed(kindSession)
		if errors.Is(err, ErrNoSecret) || (err == nil && !a.now().Before(s.ExpiresAt)) {
			return errLoginRequired
		}
		if err != nil {
			return storeError(err)
		}
		token = s.Token
	} else {
		var err error
		if token, err = a.accessToken(ctx, p, v, fresh); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(a.Stdout, token)
	return err
}

func (a *App) status(ctx context.Context, name string, p Profile) error {
	v := a.vault(name, p)
	s, err := v.getTimed(kindSession)
	if errors.Is(err, ErrNoSecret) {
		// ブラウザでログインしたときはセッションを持たない。トークンを取り直せるかで確かめる。
		if _, err := v.get(kindRefresh); err != nil {
			return errLoginRequired
		}
		if _, err := a.accessToken(ctx, p, v, true); err != nil {
			return err
		}
		_, err := fmt.Fprintf(a.Stdout, "%s: ログインしています（ブラウザ）\n", p.URL)
		return err
	}
	if err != nil {
		return storeError(err)
	}
	var me struct {
		ID           string `json:"id"`
		PrimaryEmail struct {
			Email string `json:"email"`
		} `json:"primary_email"`
		ActiveOrg struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"active_org"`
		Session struct {
			AuthMethods []string `json:"auth_methods"`
		} `json:"session"`
	}
	if _, err := a.client(p, v).json(ctx, http.MethodGet, "/v1/me", s.Token, nil, &me); err != nil {
		if e, ok := errors.AsType[*apiError](err); ok && e.Status == http.StatusUnauthorized {
			return errLoginRequired
		}
		return err
	}
	_, err = fmt.Fprintf(a.Stdout, "%s: ログインしています\n  本人: %s (%s)\n  会社: %s %s\n  認証: %s\n", p.URL, printable(me.PrimaryEmail.Email), printable(me.ID),
		printable(me.ActiveOrg.ID), printable(me.ActiveOrg.Name), printable(strings.Join(me.Session.AuthMethods, ", ")))
	return err
}

// logout はサーバーの側を失効させ、手元のトークンを消す。失効に失敗しても手元は消し、失敗を返す。
func (a *App) logout(ctx context.Context, name string, p Profile) error {
	v := a.vault(name, p)
	c := a.client(p, v)
	var failed error
	if r, err := v.get(kindRefresh); err == nil && p.ClientID != "" {
		failed = c.revoke(ctx, p, r)
	} else if err != nil && !errors.Is(err, ErrNoSecret) {
		return storeError(err)
	}
	if s, err := v.getTimed(kindSession); err == nil {
		failed = errors.Join(failed, c.logout(ctx, s.Token))
	}
	if err := v.delete(kindSession, kindAccess, kindRefresh); err != nil {
		return storeError(err)
	}
	if failed != nil {
		return fmt.Errorf("手元のトークンは消しましたが、iam の側で失効させられませんでした。ブラウザのセッションの一覧から失効させてください: %w", failed)
	}
	return nil
}
