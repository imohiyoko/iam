package wrapped_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/adapters/keystore/keyfile"
	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
	"github.com/imohiyoko/iam/shared/port"
)

// fakeKMS は鍵の名前を前に付けるだけの KMS。ほどくときは名前が合わなければ断る。
type fakeKMS struct{ key string }

func (f fakeKMS) Wrap(_ context.Context, k []byte) ([]byte, error) {
	if f.key == "encrypt-denied" {
		return nil, errors.New("access denied")
	}
	return append([]byte(f.key+"|"), k...), nil
}

func (f fakeKMS) Unwrap(_ context.Context, w []byte) ([]byte, error) {
	k, ok := bytes.CutPrefix(w, []byte(f.key+"|"))
	if !ok || f.key == "decrypt-denied" {
		return nil, errors.New("wrong key")
	}
	return k, nil
}

func init() {
	open := func(_ context.Context, cfg plugin.Config) (wrapped.KMS, error) {
		if cfg.Option("key", "") == "" {
			return nil, errors.New("key is required")
		}
		return fakeKMS{cfg.Option("key", "")}, nil
	}
	wrapped.Register("fake", []string{"key"}, open)
	wrapped.Register("fake2", []string{"key"}, open)
}

func keyring(t *testing.T, name string, opts map[string]string) *wrapped.Keyring {
	t.Helper()
	k, err := wrapped.Open(context.Background(), name, plugin.Config{Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func seal(t *testing.T, key string) (keyfile.Keys, []byte) {
	t.Helper()
	keys, err := keyfile.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keys.AuditUnkeyedUntil = 7
	b, err := keyring(t, "fake", map[string]string{"key": key}).Seal(context.Background(), keys)
	if err != nil {
		t.Fatal(err)
	}
	return keys, b
}

// 包んだものを KeyStore として読むと、file の KeyStore と同じ鍵になる。平文の鍵はファイルに出ない。
func TestKeyStoreFromWrapped(t *testing.T) {
	ctx := context.Background()
	keys, b := seal(t, "k1")
	for _, m := range []map[string]string{keys.MasterKeys, keys.IndexKeys, keys.AuditKeys} {
		for id, v := range m {
			raw, _ := base64.StdEncoding.DecodeString(v)
			if bytes.Contains(b, []byte(v)) || bytes.Contains(b, raw) || bytes.Contains(b, []byte(id)) {
				t.Fatalf("wrapped file exposes key %s", id)
			}
		}
	}
	// 暗号文なので、ほかの人が読める権限でもよい。
	path := filepath.Join(t.TempDir(), "keys.wrapped.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_WRAPPED_KEYS", string(b))
	want, _ := keyfile.FromKeys(keys)
	f, err := plugin.KeyStore("fake")
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []map[string]string{{"key": "k1", "path": path}, {"key": "k1", "variable": "TEST_WRAPPED_KEYS"}} {
		ks, err := f(ctx, plugin.Config{Options: src})
		if err != nil {
			t.Fatalf("%v: %v", src, err)
		}
		if !reflect.DeepEqual(ks, port.KeyStore(want)) {
			t.Fatalf("%v: keys differ", src)
		}
		if _, ok := ks.(port.AuditKeyStore); !ok {
			t.Fatalf("%v: must also hold audit keys", src)
		}
	}
}

func TestUnsealRejects(t *testing.T) {
	ctx := context.Background()
	_, b := seal(t, "k1")
	_, other := seal(t, "k1")
	edit := func(f func(map[string]any)) []byte {
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		f(m)
		out, _ := json.Marshal(m)
		return out
	}
	var o map[string]any
	_ = json.Unmarshal(other, &o)
	plain, _ := keyfile.Generate()
	plainJSON, _ := json.Marshal(plain)
	flip := func(v any) string {
		raw, _ := base64.StdEncoding.DecodeString(v.(string))
		raw[len(raw)-1] ^= 1
		return base64.StdEncoding.EncodeToString(raw)
	}
	for name, c := range map[string]struct {
		driver, key string
		b           []byte
		want        string
	}{
		"別の KMS の鍵":     {"fake", "k2", b, "wrong key"},
		"別のアダプタで包んだもの":  {"fake2", "k1", b, `wrapped by "fake"`},
		"アダプタの名前の書き換え":  {"fake2", "k1", edit(func(m map[string]any) { m["kms"] = "fake2" }), "corrupted"},
		"暗号文の書き換え":      {"fake", "k1", edit(func(m map[string]any) { m["ciphertext"] = flip(m["ciphertext"]) }), "corrupted"},
		"ほかのファイルの暗号文":   {"fake", "k1", edit(func(m map[string]any) { m["ciphertext"] = o["ciphertext"] }), "corrupted"},
		"短い鍵":           {"fake", "k1", edit(func(m map[string]any) { m["wrapped_key"] = []byte("k1|short") }), "32 bytes"},
		"平文の keys.json": {"fake", "k1", plainJSON, "iam keys wrap"},
		"知らない形式の版":      {"fake", "k1", edit(func(m map[string]any) { m["format"] = "iam-wrapped-keys/v2" }), "format"},
		"JSON でない":      {"fake", "k1", []byte("x"), "wrapped keys"},
		"空の暗号文":         {"fake", "k1", edit(func(m map[string]any) { delete(m, "ciphertext") }), "corrupted"},
	} {
		_, err := keyring(t, c.driver, map[string]string{"key": c.key}).Unseal(ctx, c.b)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

// 包めない・ほどけないと分かったら、包んだものを返さない。使えない鍵の組も包まない。
func TestSealVerifies(t *testing.T) {
	ctx := context.Background()
	keys, _ := keyfile.Generate()
	for _, key := range []string{"encrypt-denied", "decrypt-denied"} {
		if b, err := keyring(t, "fake", map[string]string{"key": key}).Seal(ctx, keys); err == nil || b != nil {
			t.Errorf("%s: want error", key)
		}
	}
	keys.CurrentMasterKey = "mk_missing"
	if _, err := keyring(t, "fake", map[string]string{"key": "k1"}).Seal(ctx, keys); err == nil {
		t.Error("invalid key set must not be wrapped")
	}
}

func TestOptions(t *testing.T) {
	ctx := context.Background()
	for name, opts := range map[string]map[string]string{
		"知らない項目": {"key": "k1", "paht": "x"}, "鍵なし": {"path": "x"},
	} {
		if _, err := wrapped.Open(ctx, "fake", plugin.Config{Options: opts}); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := wrapped.Open(ctx, "file", plugin.Config{}); err == nil {
		t.Error("file does not wrap keys")
	}
	for name, opts := range map[string]map[string]string{
		"置き場所なし": {"key": "k1"}, "置き場所が2つ": {"key": "k1", "path": "x", "variable": "Y"},
		"無いファイル": {"key": "k1", "path": filepath.Join(t.TempDir(), "none")}, "空の変数": {"key": "k1", "variable": "TEST_UNSET_WRAPPED"},
	} {
		if _, err := keyring(t, "fake", opts).Load(ctx); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}
