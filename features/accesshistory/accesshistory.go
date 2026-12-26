// Package accesshistory はフィーチャー access_history（本人に見せるアクセス履歴。ADR 0132）をバイナリに含める。
// import すると登録される。
package accesshistory

import (
	impl "github.com/imohiyoko/iam/authn/accesshistory"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
