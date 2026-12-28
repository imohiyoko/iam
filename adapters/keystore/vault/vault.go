// Package vault は HashiCorp Vault（と OpenBao）の Transit で包んだ鍵の組を読む KeyStore のアダプタ（ADR 0155）。
//
// 設定: address（https）、key（Transit の鍵の名前）、mount（既定 transit）、namespace、ca_file（独自の CA の PEM）、
// token_env か token_file（どちらか 1 つ。Vault Agent が書いたファイルなど）と、wrapped の path か variable。
// サーバーのトークンに要る権限は <mount>/decrypt/<key> の update だけ。包むときは <mount>/encrypt/<key> も要る。
package vault

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() {
	wrapped.Register("vault", []string{"address", "key", "mount", "namespace", "ca_file", "token_env", "token_file"}, open)
}

// nameRE は鍵の名前と、mount の / で区切った 1 つずつ（URL のパスに入れる）。
var nameRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// maxBody は応答の上限。
const maxBody = 64 << 10

type transit struct {
	base, key, namespace, token string
	client                      *http.Client
}

func open(_ context.Context, cfg plugin.Config) (wrapped.KMS, error) {
	u, err := url.Parse(cfg.Option("address", ""))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "https" && (!cfg.Dev || u.Scheme != "http")) {
		return nil, errors.New("address must be an https URL (http only in development mode)")
	}
	t := &transit{key: cfg.Option("key", ""), namespace: cfg.Option("namespace", "")}
	if !nameRE.MatchString(t.key) {
		return nil, fmt.Errorf("key %q must be the name of a transit key", t.key)
	}
	mount := cfg.Option("mount", "transit")
	for _, s := range strings.Split(mount, "/") {
		if !nameRE.MatchString(s) {
			return nil, fmt.Errorf("mount %q is invalid", mount)
		}
	}
	t.base = strings.TrimRight(u.String(), "/") + "/v1/" + mount
	if t.token, err = token(cfg); err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if p := cfg.Option("ca_file", ""); p != "" {
		pem, err := os.ReadFile(p) // #nosec G304 -- パスはホスト先の設定ファイルで指定する
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_file %s has no certificate", p)
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	}
	// 転送に従うと、トークンを別の宛先に渡しうる。
	t.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return t, nil
}

func token(cfg plugin.Config) (string, error) {
	env, path := cfg.Option("token_env", ""), cfg.Option("token_file", "")
	if (env == "") == (path == "") {
		return "", errors.New("exactly one of token_env and token_file is required")
	}
	var v, from string
	if env != "" {
		// 子プロセスに引き継がれないよう、読んだら消す。
		v, from = os.Getenv(env), env
		_ = os.Unsetenv(env)
	} else {
		b, err := os.ReadFile(path) // #nosec G304 -- パスはホスト先の設定ファイルで指定する
		if err != nil {
			return "", err
		}
		v, from = string(b), path
	}
	if v = strings.TrimSpace(v); v == "" {
		return "", fmt.Errorf("%s is empty", from)
	}
	return v, nil
}

var associatedData = base64.StdEncoding.EncodeToString([]byte(wrapped.Purpose))

func (t *transit) Wrap(ctx context.Context, key []byte) ([]byte, error) {
	out, err := t.call(ctx, "encrypt", map[string]string{
		"plaintext": base64.StdEncoding.EncodeToString(key), "associated_data": associatedData,
	})
	if err != nil {
		return nil, err
	}
	if out.Ciphertext == "" {
		return nil, errors.New("vault: response without ciphertext")
	}
	return []byte(out.Ciphertext), nil
}

func (t *transit) Unwrap(ctx context.Context, w []byte) ([]byte, error) {
	out, err := t.call(ctx, "decrypt", map[string]string{"ciphertext": string(w), "associated_data": associatedData})
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

type result struct {
	Ciphertext string `json:"ciphertext"`
	Plaintext  string `json:"plaintext"`
}

func (t *transit) call(ctx context.Context, op string, in map[string]string) (result, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return result{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.base+"/"+op+"/"+t.key, bytes.NewReader(body))
	if err != nil {
		return result{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vault-Request", "true")
	req.Header.Set("X-Vault-Token", t.token)
	if t.namespace != "" {
		req.Header.Set("X-Vault-Namespace", t.namespace)
	}
	resp, err := t.client.Do(req) // #nosec G704 -- 宛先は運用者が設定した URL
	if err != nil {
		return result{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return result{}, err
	}
	if resp.StatusCode != http.StatusOK {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(b, &e)
		return result{}, fmt.Errorf("vault: %s returned %d %q", op, resp.StatusCode, e.Errors)
	}
	var out struct {
		Data result `json:"data"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return result{}, errors.New("vault: response is not JSON")
	}
	return out.Data, nil
}
