// Package wrapped は KMS で包んだ鍵の組を読む KeyStore の共通部分（ADR 0154）。awskms・gcpkms・vault のアダプタが使う。
// アダプタの登録はしないので、import しても KeyStore は増えない。
//
// 鍵の組（keyfile の JSON）を 1 回限りの鍵（AES-256-GCM）で暗号化し、その鍵を KMS の鍵で包む。包んだファイルの形式:
//
//	{
//	  "format": "iam-wrapped-keys/v1",
//	  "kms": "awskms",            // 包んだアダプタの名前
//	  "wrapped_key": "…",         // KMS が包んだ 1 回限りの鍵（base64）
//	  "ciphertext": "…"           // nonce || AES-256-GCM(鍵の組の JSON)（base64）
//	}
//
// どの KMS の鍵を使うかはファイルに書かず、設定だけで決める。ファイルを書き換えられる人が、自分の鍵で包んだものに
// 差し替えて読ませることを防ぐため。
//
// KMS を呼ぶのは起動（と CLI）のときの 1 回だけで、ほどいた鍵はプロセスのメモリに置く。
package wrapped

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/imohiyoko/iam/adapters/keystore/keyfile"
	"github.com/imohiyoko/iam/shared/plugin"
	"github.com/imohiyoko/iam/shared/port"
)

const (
	format = "iam-wrapped-keys/v1"
	// Purpose は KMS に渡す追加の認証データ。同じ KMS の鍵で包んだ別の用途のものを取り違えない。
	Purpose = "iam/keyset/v1"
	// timeout は KMS とのやり取り（資格情報の取得と再試行を含む）の上限。
	timeout = 30 * time.Second
	// maxFile は包んだファイルの上限。
	maxFile = 1 << 20
)

// KMS は 1 回限りの鍵を包む・ほどく。追加の認証データに必ず Purpose を使い、設定で決めた鍵だけを使う。
type KMS interface {
	Wrap(ctx context.Context, key []byte) ([]byte, error)
	Unwrap(ctx context.Context, wrapped []byte) ([]byte, error)
}

// Factory は設定から KMS を作る。
type Factory func(context.Context, plugin.Config) (KMS, error)

type driver struct {
	options []string
	open    Factory
}

var drivers = map[string]driver{}

// sourceOptions は包んだ鍵の組の置き場所（どちらか 1 つ）。
var sourceOptions = []string{"path", "variable"}

// Register は KMS のアダプタを KeyStore として登録する（init で呼ぶ）。options は path・variable のほかに受け取る項目。
func Register(name string, options []string, f Factory) {
	drivers[name] = driver{options: append(slices.Clone(options), sourceOptions...), open: f}
	plugin.RegisterKeyStore(name, func(ctx context.Context, cfg plugin.Config) (port.KeyStore, error) {
		k, err := Open(ctx, name, cfg)
		if err != nil {
			return nil, err
		}
		keys, err := k.Load(ctx)
		if err != nil {
			return nil, err
		}
		return keyfile.FromKeys(keys)
	})
}

// Keyring は設定した KMS の鍵で、鍵の組を包む・ほどく（`iam keys` も使う）。
type Keyring struct {
	name string
	kms  KMS
	cfg  plugin.Config
}

// Open は設定の KMS につなぐ準備をする。包んだファイルはまだ読まない。
func Open(ctx context.Context, name string, cfg plugin.Config) (*Keyring, error) {
	d, ok := drivers[name]
	if !ok {
		return nil, fmt.Errorf("keystore %s: does not wrap keys with a KMS (or is not included in this binary)", name)
	}
	if err := cfg.CheckOptions(d.options...); err != nil {
		return nil, fmt.Errorf("keystore %s: %w", name, err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	k, err := d.open(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("keystore %s: %w", name, err)
	}
	return &Keyring{name: name, kms: k, cfg: cfg}, nil
}

type file struct {
	Format     string `json:"format"`
	KMS        string `json:"kms"`
	WrappedKey []byte `json:"wrapped_key"`
	Ciphertext []byte `json:"ciphertext"`
}

// Seal は鍵の組を包む。ほどいて元に戻ることまで確かめてから返す（元のファイルを消してから読めないと分かることを防ぐ）。
func (k *Keyring) Seal(ctx context.Context, keys keyfile.Keys) ([]byte, error) {
	if _, err := keyfile.FromKeys(keys); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(keys)
	if err != nil {
		return nil, err
	}
	dk := make([]byte, keyfile.KeySize)
	if _, err := rand.Read(dk); err != nil {
		return nil, err
	}
	g, err := aead(dk)
	if err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	w, err := k.kms.Wrap(wctx, dk)
	if err != nil {
		return nil, fmt.Errorf("keystore %s: wrap: %w", k.name, err)
	}
	ct := g.Seal(nil, nil, plain, k.aad()) // #nosec G407 -- NewGCMWithRandomNonce が nonce を乱数で作る（渡すと拒む）
	b, err := json.MarshalIndent(file{Format: format, KMS: k.name, WrappedKey: w, Ciphertext: ct}, "", "  ")
	if err != nil {
		return nil, err
	}
	back, err := k.Unseal(ctx, b)
	if err != nil {
		return nil, fmt.Errorf("verify wrapped keys: %w", err)
	}
	again, err := json.Marshal(back)
	if err != nil {
		return nil, err
	}
	if string(again) != string(plain) {
		return nil, fmt.Errorf("keystore %s: wrapped keys do not match the original", k.name)
	}
	return append(b, '\n'), nil
}

// Unseal は Seal の逆。
func (k *Keyring) Unseal(ctx context.Context, b []byte) (keyfile.Keys, error) {
	fail := func(err error) (keyfile.Keys, error) {
		return keyfile.Keys{}, fmt.Errorf("keystore %s: %w", k.name, err)
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return fail(fmt.Errorf("wrapped keys: %w", err))
	}
	if f.Format != format {
		return fail(fmt.Errorf("not wrapped keys (format %q, want %q); wrap keys.json with `iam keys wrap`", f.Format, format))
	}
	if f.KMS != k.name {
		return fail(fmt.Errorf("keys were wrapped by %q", f.KMS))
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dk, err := k.kms.Unwrap(ctx, f.WrappedKey)
	if err != nil {
		return fail(fmt.Errorf("unwrap: %w", err))
	}
	g, err := aead(dk)
	if err != nil {
		return fail(err)
	}
	plain, err := g.Open(nil, nil, f.Ciphertext, k.aad())
	if err != nil {
		return fail(errors.New("wrapped keys are corrupted"))
	}
	var keys keyfile.Keys
	if err := json.Unmarshal(plain, &keys); err != nil {
		return fail(errors.New("wrapped keys do not contain a key set"))
	}
	return keys, nil
}

// Load は設定の path か variable にある、包んだ鍵の組をほどく。
func (k *Keyring) Load(ctx context.Context) (keyfile.Keys, error) {
	b, err := k.read()
	if err != nil {
		return keyfile.Keys{}, fmt.Errorf("keystore %s: %w", k.name, err)
	}
	return k.Unseal(ctx, b)
}

// read は包んだ鍵の組を読む。中身は暗号文なので、keys.json と違ってファイルの権限は問わない（ConfigMap などに置ける）。
func (k *Keyring) read() ([]byte, error) {
	path, variable := k.cfg.Option("path", ""), k.cfg.Option("variable", "")
	if (path == "") == (variable == "") {
		return nil, errors.New("exactly one of path and variable is required")
	}
	if variable != "" {
		v := os.Getenv(variable)
		if v == "" {
			return nil, fmt.Errorf("%s is not set", variable)
		}
		return []byte(v), nil
	}
	f, err := os.Open(path) // #nosec G304 -- パスはホスト先の設定ファイルで指定する
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return b, nil
}

func (k *Keyring) aad() []byte { return []byte(Purpose + "\x00" + k.name) }

func aead(key []byte) (cipher.AEAD, error) {
	if len(key) != keyfile.KeySize {
		return nil, fmt.Errorf("unwrapped key must be %d bytes", keyfile.KeySize)
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}
