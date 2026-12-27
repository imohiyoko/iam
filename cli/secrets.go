package cli

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Secrets は秘密の置き場所。無いキーの Get は ErrNoSecret、無いキーの Delete は nil を返す。
type Secrets interface {
	Get(key string) (string, error)
	Set(key, value string) error
	Delete(key string) error
}

// ErrNoSecret は、その秘密が置かれていないこと。
var ErrNoSecret = errors.New("no such secret")

// 秘密の種類。
const (
	kindPassword = "password"
	kindSession  = "session"
	kindAccess   = "access"
	kindRefresh  = "refresh"
	kindDevice   = "device" // 端末を見分ける Cookie（ADR 0105）。これだけではログインできない
)

var allKinds = []string{kindPassword, kindSession, kindAccess, kindRefresh, kindDevice}

// vault はプロファイル1つ分の秘密。
type vault struct {
	s Secrets
	// prefix は登録の ID・名前・URL・メールを含む。登録の URL が変われば、前の URL のために預けた秘密は見つからない（別のサーバーに送らない）。
	prefix string
}

func (a *App) vault(name string, p Profile) vault {
	s := a.Keyring
	if p.Store == StoreFile {
		s = fileSecrets{path: filepath.Join(a.Dir, "secrets-"+name+".json")}
	}
	return vault{s: s, prefix: p.ID + "|" + name + "|" + p.URL + "|" + p.Email + "|"}
}

func (v vault) get(kind string) (string, error) { return v.s.Get(v.prefix + kind) }
func (v vault) set(kind, value string) error    { return v.s.Set(v.prefix+kind, value) }
func (v vault) delete(kinds ...string) (err error) {
	for _, k := range kinds {
		err = errors.Join(err, v.s.Delete(v.prefix+k))
	}
	return err
}

// timed は期限のあるトークン。
type timed struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (v vault) getTimed(kind string) (timed, error) {
	var t timed
	s, err := v.get(kind)
	if err != nil {
		return t, err
	}
	if json.Unmarshal([]byte(s), &t) != nil || t.Token == "" {
		return t, ErrNoSecret
	}
	return t, nil
}

func (v vault) setTimed(kind string, t timed) error {
	b, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return v.set(kind, string(b))
}

// fileSecrets は本人だけが読めるファイル。保管庫の無い環境（サーバー・コンテナ）で、明示して選んだときだけ使う。
type fileSecrets struct{ path string }

func (f fileSecrets) load() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(f.path)
	if errors.Is(err, fs.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(b, &m)
}

func (f fileSecrets) Get(key string) (string, error) {
	m, err := f.load()
	if err != nil {
		return "", err
	}
	v, ok := m[key]
	if !ok {
		return "", ErrNoSecret
	}
	return v, nil
}

func (f fileSecrets) Set(key, value string) error {
	m, err := f.load()
	if err != nil {
		return err
	}
	m[key] = value
	return writePrivate(f.path, m)
}

func (f fileSecrets) Delete(key string) error {
	m, err := f.load()
	if err != nil {
		return err
	}
	if _, ok := m[key]; !ok {
		return nil
	}
	delete(m, key)
	if len(m) == 0 {
		return os.Remove(f.path)
	}
	return writePrivate(f.path, m)
}
