package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Profile は1つのログイン先の登録。秘密は持たない（秘密は Secrets に置く）。
type Profile struct {
	// ID は登録ごとの乱数で、秘密のキーに入れる。相手・本人・置き場所が変われば作り直すので、消せずに残った前の秘密や、別の設定の
	// 置き場所（IAM_CLI_DIR。ロックも別になる）の同じ名前の登録の秘密を取り違えない。
	ID string `json:"id"`
	// URL は iam の公開 URL（issuer。realm をパスで指すときは /realms/{slug} まで）。
	URL   string `json:"url"`
	Email string `json:"email,omitempty"`
	// Org は入る Org の公開 ID。空ならサーバーの決定（前回の Org など）に任せる。
	Org string `json:"org,omitempty"`
	// ClientID はサービスの API 向けのアクセストークンを受け取る連携先（公開クライアント）。ブラウザでのログインにも要る。
	ClientID string `json:"client_id,omitempty"`
	// Resource は呼び出す API（RFC 8707。iam に登録したリソースの URI）。
	Resource string   `json:"resource,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	// Store は秘密の置き場所。
	Store string `json:"store,omitempty"`
}

// 秘密の置き場所。
const (
	StoreKeyring = "keyring" // OS の保管庫（既定）
	StoreFile    = "file"    // 本人だけが読めるファイル。パスワードは置かない
)

type configFile struct {
	Profiles map[string]Profile `json:"profiles"`
}

var profileName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$`)

// validate は登録の形を確かめ、URL の末尾の / を除く。
func (p *Profile) validate() error {
	u, err := url.Parse(p.URL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("-url には iam の公開 URL（例: https://id.example.com）を指定してください")
	}
	if h := u.Hostname(); u.Scheme != "https" && (u.Scheme != "http" || (h != "localhost" && h != "127.0.0.1" && h != "::1")) {
		return errors.New("-url は https にしてください（http は手元の localhost だけ）")
	}
	p.URL = strings.TrimRight(p.URL, "/")
	switch p.Store {
	case "":
		p.Store = StoreKeyring
	case StoreKeyring, StoreFile:
	default:
		return fmt.Errorf("-store は %s か %s です", StoreKeyring, StoreFile)
	}
	if p.Resource != "" && p.ClientID == "" {
		return errors.New("-resource には -client-id も要ります")
	}
	return nil
}

func (a *App) loadConfig() (configFile, error) {
	c := configFile{Profiles: map[string]Profile{}}
	b, err := os.ReadFile(filepath.Join(a.Dir, "config.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("config.json を読めません: %w", err)
	}
	if c.Profiles == nil {
		c.Profiles = map[string]Profile{}
	}
	return c, nil
}

// updateConfig は config.json を読み直して書き換える。全プロファイルが1つのファイルなので、プロファイルごとのロックとは別に、共通の
// ロックを取る（名前は . で始められないので、プロファイルのロックと重ならない）。
func (a *App) updateConfig(ctx context.Context, edit func(map[string]Profile)) error {
	return a.locked(ctx, ".config", func() error {
		c, err := a.loadConfig()
		if err != nil {
			return err
		}
		edit(c.Profiles)
		return writePrivate(filepath.Join(a.Dir, "config.json"), c)
	})
}

// profile は name の登録を返す。手で書き換えられた URL にもパスワードを送らないよう、読むたびに形を確かめる。
func (a *App) profile(name string) (Profile, error) {
	c, err := a.loadConfig()
	if err != nil {
		return Profile{}, err
	}
	p, ok := c.Profiles[name]
	if !ok {
		return p, fmt.Errorf("プロファイル %q がありません。先に iam-cli profile set -profile %s -url <URL> -email <メール> で登録してください", name, name)
	}
	return p, p.validate()
}

// writePrivate は v を JSON で、本人だけが読めるファイルに置き換える（途中で止まっても前の中身が残る）。
func writePrivate(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // 0600 で作られる
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func sortedNames(m map[string]Profile) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}
