// Package gcpkms は Google Cloud KMS で包んだ鍵の組を読む KeyStore のアダプタ（ADR 0155）。
//
// 設定: key（projects/…/locations/…/keyRings/…/cryptoKeys/…。対称鍵）と、wrapped の path か variable。
// 資格情報は Application Default Credentials（環境変数、Workload Identity、メタデータサーバーなど）で探し、iam の設定には書かない。
// サーバーに要る権限は cloudkms.cryptoKeyVersions.useToDecrypt だけ。包むときは useToEncrypt も要る。
//
// 呼ぶのは encrypt と decrypt の 2 つだけなので、gRPC のクライアントは使わず REST で呼ぶ。
package gcpkms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"regexp"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() { wrapped.Register("gcpkms", []string{"key"}, open) }

const (
	endpoint = "https://cloudkms.googleapis.com"
	scope    = "https://www.googleapis.com/auth/cloudkms"
	// maxBody は応答の上限。
	maxBody = 256 << 10
	// tokenTimeout はアクセストークンの取得の 1 回の要求の上限。
	tokenTimeout = 10 * time.Second
)

// keyRE は CryptoKey の名前。版（cryptoKeyVersions）は付けない：包むのは主の版で、ほどく版は暗号文から決まる。
var keyRE = regexp.MustCompile(`^projects/[A-Za-z0-9.:_-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$`)

type client struct {
	base, key string
	http      *http.Client
	token     oauth2.TokenSource
}

func open(_ context.Context, cfg plugin.Config) (wrapped.KMS, error) {
	key := cfg.Option("key", "")
	if !keyRE.MatchString(key) {
		return nil, fmt.Errorf("key %q must be projects/…/locations/…/keyRings/…/cryptoKeys/…", key)
	}
	// TokenSource は渡した ctx を後のトークンの取得にも使うので、呼び出しごとに切れる ctx は渡さず、HTTP のほうに上限を付ける。
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Timeout: tokenTimeout})
	creds, err := google.FindDefaultCredentials(ctx, scope)
	if err != nil {
		return nil, err
	}
	return newClient(endpoint, key, creds.TokenSource), nil
}

func newClient(base, key string, ts oauth2.TokenSource) *client {
	return &client{base: base, key: key, token: ts, http: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func checksum(b []byte) int64 { return int64(crc32.Checksum(b, castagnoli)) }

// request と response は encrypt・decrypt で使う項目。CRC32C は JSON では文字列の int64。
type request struct {
	Plaintext        []byte `json:"plaintext,omitempty"`
	PlaintextCRC     int64  `json:"plaintextCrc32c,omitempty,string"`
	Ciphertext       []byte `json:"ciphertext,omitempty"`
	CiphertextCRC    int64  `json:"ciphertextCrc32c,omitempty,string"`
	AdditionalData   []byte `json:"additionalAuthenticatedData"`
	AdditionalDataCR int64  `json:"additionalAuthenticatedDataCrc32c,string"`
}

type response struct {
	Plaintext        []byte `json:"plaintext"`
	PlaintextCRC     *int64 `json:"plaintextCrc32c,string"`
	Ciphertext       []byte `json:"ciphertext"`
	CiphertextCRC    *int64 `json:"ciphertextCrc32c,string"`
	VerifiedPlain    bool   `json:"verifiedPlaintextCrc32c"`
	VerifiedAddition bool   `json:"verifiedAdditionalAuthenticatedDataCrc32c"`
}

func (c *client) Wrap(ctx context.Context, key []byte) ([]byte, error) {
	out, err := c.call(ctx, "encrypt", request{Plaintext: key, PlaintextCRC: checksum(key)})
	if err != nil {
		return nil, err
	}
	if !out.VerifiedPlain || !out.VerifiedAddition || out.CiphertextCRC == nil || *out.CiphertextCRC != checksum(out.Ciphertext) {
		return nil, errors.New("gcpkms: encrypt: checksum mismatch in transit")
	}
	return out.Ciphertext, nil
}

func (c *client) Unwrap(ctx context.Context, w []byte) ([]byte, error) {
	out, err := c.call(ctx, "decrypt", request{Ciphertext: w, CiphertextCRC: checksum(w)})
	if err != nil {
		return nil, err
	}
	if out.PlaintextCRC == nil || *out.PlaintextCRC != checksum(out.Plaintext) {
		return nil, errors.New("gcpkms: decrypt: checksum mismatch in transit")
	}
	return out.Plaintext, nil
}

func (c *client) call(ctx context.Context, op string, in request) (response, error) {
	in.AdditionalData = []byte(wrapped.Purpose)
	in.AdditionalDataCR = checksum(in.AdditionalData)
	body, err := json.Marshal(in)
	if err != nil {
		return response{}, err
	}
	tok, err := c.token.Token()
	if err != nil {
		return response{}, fmt.Errorf("gcpkms: credentials: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/"+c.key+":"+op, bytes.NewReader(body))
	if err != nil {
		return response{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	tok.SetAuthHeader(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return response{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return response{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Error struct {
				Status  string `json:"status"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		return response{}, fmt.Errorf("gcpkms: %s returned %d %s %q", op, resp.StatusCode, e.Error.Status, e.Error.Message)
	}
	var out response
	if err := json.Unmarshal(b, &out); err != nil {
		return response{}, errors.New("gcpkms: response is not JSON")
	}
	return out, nil
}
