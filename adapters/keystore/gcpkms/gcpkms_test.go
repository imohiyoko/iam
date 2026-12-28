package gcpkms

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/oauth2"

	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

const keyName = "projects/p/locations/asia-northeast1/keyRings/iam/cryptoKeys/keyset"

// fakeKMS は encrypt・decrypt の REST の形だけをまねる。corrupt なら応答の CRC32C を合わなくする。
func fakeKMS(t *testing.T, corrupt bool) *client {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var in map[string]string // CRC32C も文字列で送る
		if err := json.Unmarshal(b, &in); err != nil {
			t.Errorf("request: %v: %s", err, b)
		}
		raw := func(k string) []byte { v, _ := base64.StdEncoding.DecodeString(in[k]); return v }
		sum := func(b []byte) string {
			n := checksum(b)
			if corrupt {
				n++
			}
			return strconv.FormatInt(n, 10)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"error":{"code":403,"message":"denied","status":"PERMISSION_DENIED"}}`)
			return
		}
		aad := raw("additionalAuthenticatedData")
		if string(aad) != wrapped.Purpose || in["additionalAuthenticatedDataCrc32c"] != strconv.FormatInt(checksum(aad), 10) {
			t.Errorf("additional data: %v", in)
		}
		switch r.URL.Path {
		case "/v1/" + keyName + ":encrypt":
			p := raw("plaintext")
			if in["plaintextCrc32c"] != strconv.FormatInt(checksum(p), 10) {
				t.Errorf("plaintextCrc32c = %q", in["plaintextCrc32c"])
			}
			ct := append([]byte("ct|"), p...)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": keyName + "/cryptoKeyVersions/1", "ciphertext": ct, "ciphertextCrc32c": sum(ct),
				"verifiedPlaintextCrc32c": true, "verifiedAdditionalAuthenticatedDataCrc32c": true, "protectionLevel": "HSM"})
		case "/v1/" + keyName + ":decrypt":
			p := bytes.TrimPrefix(raw("ciphertext"), []byte("ct|"))
			_ = json.NewEncoder(w).Encode(map[string]any{"plaintext": p, "plaintextCrc32c": sum(p), "usedPrimary": true})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	t.Cleanup(s.Close)
	return newClient(s.URL, keyName, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}))
}

func TestWrapUnwrap(t *testing.T) {
	ctx := context.Background()
	c := fakeKMS(t, false)
	key := bytes.Repeat([]byte{7}, 32)
	w, err := c.Wrap(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Unwrap(ctx, w); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("%x, %v", got, err)
	}
	c.token = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "bad"})
	if _, err := c.Unwrap(ctx, w); err == nil || !strings.Contains(err.Error(), "PERMISSION_DENIED") {
		t.Fatalf("denied: %v", err)
	}
}

func TestChecksumMismatch(t *testing.T) {
	ctx := context.Background()
	c := fakeKMS(t, true)
	if _, err := c.Wrap(ctx, bytes.Repeat([]byte{7}, 32)); err == nil {
		t.Error("encrypt: want error")
	}
	if _, err := c.Unwrap(ctx, []byte("ct|x")); err == nil {
		t.Error("decrypt: want error")
	}
}

func TestKeyName(t *testing.T) {
	for _, k := range []string{"", "keyset", keyName + "/cryptoKeyVersions/1", "projects/p/locations/l/keyRings/r/cryptoKeys/../x"} {
		if _, err := wrapped.Open(context.Background(), "gcpkms", plugin.Config{Options: map[string]string{"key": k}}); err == nil || !strings.Contains(err.Error(), "must be projects/") {
			t.Errorf("%q: %v", k, err)
		}
	}
}
