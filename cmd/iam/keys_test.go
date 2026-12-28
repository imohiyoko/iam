package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// keys の generate・wrap・unwrap と、包んだ鍵での起動（ADR 0154）。KMS は Vault の Transit の形だけをまねる。
func TestKeysWrappedByKMS(t *testing.T) {
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		_ = json.NewDecoder(r.Body).Decode(&in)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{
			"ciphertext": "vault:v1:" + in["plaintext"], "plaintext": strings.TrimPrefix(in["ciphertext"], "vault:v1:"),
		}})
	}))
	t.Cleanup(vault.Close)
	dir := t.TempDir()
	at := func(n string) string { return filepath.Join(dir, n) }
	if err := os.WriteFile(at("token"), []byte("t"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := func(name, keystore string) string {
		cfg := fmt.Sprintf("dev: true\nfeatures: []\nstorage: {driver: sqlite, path: %q}\nephemeral: {driver: memory}\nkeystore: %s\nevent_sink: {driver: stdout}\nnotifier: {driver: dev}\n",
			at("iam.db"), keystore)
		if err := os.WriteFile(at(name), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		return at(name)
	}
	kms := config("kms.yaml", fmt.Sprintf("{driver: vault, address: %q, key: iam, token_file: %q, path: %q}", vault.URL, at("token"), at("wrapped.json")))
	plain := config("file.yaml", fmt.Sprintf("{driver: file, path: %q}", at("keys.json")))
	iam := func(args ...string) error {
		var out bytes.Buffer
		err := run(context.Background(), args, &out, &out)
		if err != nil {
			return fmt.Errorf("%w\n%s", err, out.String())
		}
		return nil
	}

	// 平文の keys.json で動いている構成を、同じ鍵のまま包んだものに移す。
	for _, args := range [][]string{
		{"keys", "generate", "-out", at("keys.json")},
		{"operator", "create", "-config", plain, "-email", "op@example.com"},
		{"keys", "wrap", "-config", kms, "-in", at("keys.json"), "-out", at("wrapped.json")},
		{"operator", "create", "-config", kms, "-email", "op@example.com"},
		{"keys", "unwrap", "-config", kms, "-out", at("back.json")},
		{"keys", "generate", "-config", kms, "-out", at("new.json")},
	} {
		if err := iam(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	a, _ := os.ReadFile(at("keys.json"))
	b, _ := os.ReadFile(at("back.json"))
	if len(a) == 0 || !bytes.Equal(a, b) {
		t.Fatal("unwrap must return the original keys")
	}
	if n, _ := os.ReadFile(at("new.json")); !bytes.Contains(n, []byte("iam-wrapped-keys/v1")) || bytes.Contains(n, []byte("master_keys")) {
		t.Fatalf("generate -config must write wrapped keys: %s", n)
	}
	for name, args := range map[string][]string{
		"上書き":          {"keys", "wrap", "-config", kms, "-in", at("keys.json"), "-out", at("wrapped.json")},
		"KMS でない構成":    {"keys", "wrap", "-config", plain, "-in", at("keys.json"), "-out", at("x.json")},
		"KMS でない構成で作る": {"keys", "generate", "-config", plain, "-out", at("x.json")},
	} {
		if err := iam(args...); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if _, err := os.Stat(at("x.json")); err == nil {
		t.Error("failed commands must not write keys")
	}
}
