// Package userimport はフィーチャー user_import（他の認証基盤の利用者の取り込み。ADR 0154）をバイナリに含める。import すると登録される。
package userimport

import (
	impl "github.com/imohiyoko/iam/authn/userimport"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
