// Package takeoverresponse はフィーチャー takeover_response（本人が乗っ取りに気づいて止める。ADR 0133）を
// バイナリに含める。import すると登録される。
package takeoverresponse

import (
	impl "github.com/imohiyoko/iam/authn/takeover"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
