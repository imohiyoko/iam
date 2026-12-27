// Package orgserviceaccounts はフィーチャー org_service_accounts（Org の管理者による、その Org のサービスアカウントの管理。
// ADR 0141）をバイナリに含める。import すると登録される。
package orgserviceaccounts

import (
	"github.com/imohiyoko/iam/authn/serviceaccount"
	"github.com/imohiyoko/iam/shared/feature"
)

func init() { feature.Register(serviceaccount.OrgFeature) }
