// Package publicclientcredentials はフィーチャー public_client_credentials（サービスアカウントの client credentials を
// 公開の /oauth2/token でも受ける。ADR 0146）をバイナリに含める。import すると登録される。
package publicclientcredentials

import (
	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(serviceaccount.PublicTokenFeature) }
