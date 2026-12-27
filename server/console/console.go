// Package console は運営者の画面（フィーチャー admin_console。ADR 0144、0145）の宣言と、組み込みの OIDC クライアントの決まり。
//
// 運営者の画面は管理のリスナーで動く機密の OIDC クライアント（BFF）で、iam の公開の issuer に標準の認可コードフロー + PKCE で
// ログインし、管理 API に向けたトークン（RFC 8707）を DPoP（RFC 9449）に結び付けて受ける。トークンはサーバーの側だけに置く。
package console

import (
	"strings"

	"github.com/imohiyoko/iam/shared/feature"
)

// Feature は運営者の画面のフィーチャー（既定オフ）。
var Feature = feature.Feature{Name: feature.AdminConsole, DataVersion: 1, Requires: []string{feature.DPoP, feature.ResourceIndicators}}

// ClientID は組み込みの OIDC クライアントの client_id。管理 API からは作れず、変えられず、消せない。
const ClientID = "iam-admin-console"

// 管理のリスナーの道。
const (
	Prefix            = "/console"
	CallbackPath      = Prefix + "/auth/callback"
	BackchannelPath   = Prefix + "/auth/backchannel-logout"
	APIPrefix         = Prefix + "/api"
	resourcePath      = "/v1/admin"
	resourceNameValue = "iam 管理 API（運営者の画面）"
)

// ResourceName は組み込みのリソースの名前。
const ResourceName = resourceNameValue

// Resource は、運営者の画面のオリジン base から、管理 API に向けたトークンの resource（aud）を返す。
func Resource(base string) string { return strings.TrimSuffix(base, "/") + resourcePath }

// RedirectURI は組み込みのクライアントの戻り先。
func RedirectURI(base string) string { return strings.TrimSuffix(base, "/") + CallbackPath }

// BackchannelLogoutURI は組み込みのクライアントの Back-Channel Logout の送り先。
func BackchannelLogoutURI(base string) string { return strings.TrimSuffix(base, "/") + BackchannelPath }
