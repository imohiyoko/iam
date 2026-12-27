// Package accessreview はフィーチャー access_review をバイナリに含める（design.md 11.11）。import すると登録される。
package accessreview

import (
	"github.com/imohiyoko/iam/authz/manage"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(manage.AccessReviewFeature) }
