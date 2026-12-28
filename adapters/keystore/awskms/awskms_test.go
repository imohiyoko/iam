package awskms

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/imohiyoko/iam/adapters/keystore/keyfile"
	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

const keyARN = "arn:aws:kms:ap-northeast-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

// fakeKMS は Encrypt・Decrypt の JSON の形だけをまねる。鍵の指定が無い・違う要求は断る。
func fakeKMS(t *testing.T) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			KeyId                     string
			Plaintext, CiphertextBlob []byte
			EncryptionContext         map[string]string
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		fail := func(typ string) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"__type": typ, "message": typ})
		}
		if !strings.Contains(r.Header.Get("Authorization"), "/ap-northeast-1/kms/") {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if in.EncryptionContext["purpose"] != wrapped.Purpose {
			fail("InvalidCiphertextException")
			return
		}
		prefix := in.KeyId + "|"
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.Encrypt":
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyId, "CiphertextBlob": append([]byte(prefix), in.Plaintext...)})
		case "TrentService.Decrypt":
			p, ok := strings.CutPrefix(string(in.CiphertextBlob), prefix)
			if in.KeyId == "" || !ok {
				fail("IncorrectKeyException")
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"KeyId": in.KeyId, "Plaintext": []byte(p)})
		default:
			t.Errorf("unexpected target %q", r.Header.Get("X-Amz-Target"))
		}
	}))
	t.Cleanup(s.Close)
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL_KMS": s.URL, "AWS_ACCESS_KEY_ID": "AKIDEXAMPLE", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "",
		"AWS_CONFIG_FILE": "/nonexistent", "AWS_SHARED_CREDENTIALS_FILE": "/nonexistent", "AWS_PROFILE": "", "AWS_REGION": "",
	} {
		t.Setenv(k, v)
	}
}

func TestWrapUnwrap(t *testing.T) {
	fakeKMS(t)
	ctx := context.Background()
	open := func(key string) *wrapped.Keyring {
		k, err := wrapped.Open(ctx, "awskms", plugin.Config{Options: map[string]string{"key": key, "region": "ap-northeast-1"}})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	keys, _ := keyfile.Generate()
	b, err := open(keyARN).Seal(ctx, keys)
	if err != nil {
		t.Fatal(err)
	}
	back, err := open(keyARN).Unseal(ctx, b)
	if err != nil || back.CurrentMasterKey != keys.CurrentMasterKey {
		t.Fatalf("%+v, %v", back, err)
	}
	// 設定と違う鍵で包んだものは、ほどける権限があっても使わない。
	if _, err := open("alias/other").Unseal(ctx, b); err == nil || !strings.Contains(err.Error(), "IncorrectKeyException") {
		t.Fatalf("other key: %v", err)
	}
}

func TestKeyRequired(t *testing.T) {
	if _, err := wrapped.Open(context.Background(), "awskms", plugin.Config{}); err == nil {
		t.Fatal("want error")
	}
}
