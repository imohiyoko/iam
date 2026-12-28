// Package awskms は AWS KMS で包んだ鍵の組を読む KeyStore のアダプタ（ADR 0155）。
//
// 設定: key（対称鍵の ARN・ID・エイリアス）、region（省けば AWS の標準の決め方）と、wrapped の path か variable。
// 資格情報は AWS SDK の標準の順（環境変数、IRSA、ECS、EC2 のロールなど）で探し、iam の設定には書かない。
// サーバーに要る権限は kms:Decrypt だけ。包むときは kms:Encrypt も要る。
package awskms

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/imohiyoko/iam/adapters/keystore/wrapped"
	"github.com/imohiyoko/iam/shared/plugin"
)

func init() { wrapped.Register("awskms", []string{"key", "region"}, open) }

type client struct {
	kms *kms.Client
	key string
}

func open(ctx context.Context, cfg plugin.Config) (wrapped.KMS, error) {
	key := cfg.Option("key", "")
	if key == "" {
		return nil, errors.New("key is required (the ARN, ID or alias of a symmetric KMS key)")
	}
	var opts []func(*config.LoadOptions) error
	if r := cfg.Option("region", ""); r != "" {
		opts = append(opts, config.WithRegion(r))
	}
	ac, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, err
	}
	return &client{kms: kms.NewFromConfig(ac), key: key}, nil
}

// encryptionContext は追加の認証データ。CloudTrail にも残る。
var encryptionContext = map[string]string{"purpose": wrapped.Purpose}

func (c *client) Wrap(ctx context.Context, key []byte) ([]byte, error) {
	out, err := c.kms.Encrypt(ctx, &kms.EncryptInput{KeyId: &c.key, Plaintext: key, EncryptionContext: encryptionContext})
	if err != nil {
		return nil, err
	}
	return out.CiphertextBlob, nil
}

// Unwrap は設定の鍵を必ず指定する。省くと、AWS は暗号文に書かれた鍵（ほかのアカウントのものも）を使う。
func (c *client) Unwrap(ctx context.Context, w []byte) ([]byte, error) {
	out, err := c.kms.Decrypt(ctx, &kms.DecryptInput{KeyId: &c.key, CiphertextBlob: w, EncryptionContext: encryptionContext})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}
