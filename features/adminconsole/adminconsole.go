// Package adminconsole はフィーチャー admin_console（運営者の画面。ADR 0144、0145）をバイナリに含める。
// import すると登録される。
package adminconsole

import (
	impl "github.com/imohiyoko/iam/server/console"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
