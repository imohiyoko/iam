// Package entitlements はフィーチャー entitlements（課金のプラン・利用権・シート。ADR 0131）をバイナリに含める
// （design.md 11.11）。import すると登録される。
package entitlements

import (
	impl "github.com/imohiyoko/iam/entitlements"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
