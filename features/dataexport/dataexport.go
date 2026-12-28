// Package dataexport はフィーチャー data_export（本人のデータの書き出し。ADR 0160）をバイナリに含める。
// import すると登録される。
package dataexport

import (
	impl "github.com/imohiyoko/iam/account/export"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
