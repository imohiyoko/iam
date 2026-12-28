// Package terms はフィーチャー terms（規約の版と本人の同意の記録。ADR 0158）をバイナリに含める。
// import すると登録される。
package terms

import (
	impl "github.com/imohiyoko/iam/account/terms"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
