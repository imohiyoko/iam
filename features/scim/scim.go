// Package scim はフィーチャー scim をバイナリに含める（design.md 11.11）。import すると登録される。
package scim

import (
	impl "github.com/imohiyoko/iam/authn/scim"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(impl.Feature) }
