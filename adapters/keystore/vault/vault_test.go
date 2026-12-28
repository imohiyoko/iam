package vault

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/adapters/keystore/keyfile"
	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

// fakeTransit は Transit の encrypt / decrypt の形だけをまねる。暗号文は associated_data と平文をつないだもの。
func fakeTransit(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fail := func(code int, msg string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{msg}})
		}
		if r.Header.Get("X-Vault-Token") != "s.token" || r.Header.Get("X-Vault-Namespace") != "team" {
			fail(http.StatusForbidden, "permission denied")
			return
		}
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		switch r.URL.Path {
		case "/v1/kv/transit/encrypt/iam":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + in["associated_data"] + ":" + in["plaintext"]}})
		case "/v1/kv/transit/decrypt/iam":
			p, ok := strings.CutPrefix(in["ciphertext"], "vault:v1:"+in["associated_data"]+":")
			if !ok {
				fail(http.StatusBadRequest, "cipher: message authentication failed")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"plaintext": p}})
		case "/v1/moved/decrypt/iam":
			http.Redirect(w, r, "/v1/kv/transit/decrypt/iam", http.StatusTemporaryRedirect)
		default:
			fail(http.StatusNotFound, "no handler for route")
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func options(t *testing.T, s *httptest.Server) map[string]string {
	t.Helper()
	dir := t.TempDir()
	ca, tok := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tok, []byte("s.token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"address": s.URL + "/", "key": "iam", "mount": "kv/transit", "namespace": "team", "ca_file": ca, "token_file": tok}
}

func TestWrapUnwrap(t *testing.T) {
	ctx := context.Background()
	opts := options(t, fakeTransit(t))
	k, err := wrapped.Open(ctx, "vault", plugin.Config{Options: opts})
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := keyfile.Generate()
	b, err := k.Seal(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}
	back, err := k.Unseal(ctx, b)
	if err != nil || back.CurrentMasterKey != keys.CurrentMasterKey {
		t.Fatalf("%+v, %v", back, err)
	}
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	s := fakeTransit(t)
	call := func(change func(map[string]string)) error {
		opts := options(t, s)
		change(opts)
		k, err := open(ctx, plugin.Config{Options: opts})
		if err != nil {
			t.Fatal(err)
		}
		_, err = k.Unwrap(ctx, []byte("vault:v1:other:"+base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))))
		return err
	}
	for name, c := range map[string]struct {
		change func(map[string]string)
		want   string
	}{
		"用途の違う暗号文": {func(map[string]string) {}, "message authentication failed"},
		"権限なし":     {func(o map[string]string) { o["namespace"] = "x" }, "permission denied"},
		"転送に従わない":  {func(o map[string]string) { o["mount"] = "moved" }, "307"},
		"CA を信じない": {func(o map[string]string) { delete(o, "ca_file") }, "certificate"},
	} {
		if err := call(c.change); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		} else if strings.Contains(err.Error(), "s.token") {
			t.Errorf("%s: error exposes the token", name)
		}
	}
}

func TestOptions(t *testing.T) {
	ctx := context.Background()
	s := fakeTransit(t)
	for name, change := range map[string]func(map[string]string){
		"http":        func(o map[string]string) { o["address"] = "http://vault.example" },
		"address なし":  func(o map[string]string) { delete(o, "address") },
		"key なし":      func(o map[string]string) { delete(o, "key") },
		"key にパス":     func(o map[string]string) { o["key"] = "../sys/seal" },
		"mount に ..":  func(o map[string]string) { o["mount"] = "a/../sys" },
		"トークンなし":      func(o map[string]string) { delete(o, "token_file") },
		"トークンが2か所":    func(o map[string]string) { o["token_env"] = "T" },
		"空のトークン":      func(o map[string]string) { delete(o, "token_file"); o["token_env"] = "TEST_UNSET_VAULT_TOKEN" },
		"CA のファイルが違う": func(o map[string]string) { o["ca_file"] = o["token_file"] },
	} {
		opts := options(t, s)
		change(opts)
		if _, err := open(ctx, plugin.Config{Options: opts}); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	// 環境変数のトークンは読んだら消す。
	t.Setenv("TEST_VAULT_TOKEN", "s.token")
	opts := options(t, s)
	delete(opts, "token_file")
	opts["token_env"] = "TEST_VAULT_TOKEN"
	if _, err := open(ctx, plugin.Config{Options: opts}); err != nil {
		t.Fatal(err)
	}
	if _, ok := os.LookupEnv("TEST_VAULT_TOKEN"); ok {
		t.Error("token must be removed from the environment")
	}
}
