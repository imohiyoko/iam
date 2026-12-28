// Package role は組み込みのロールと、その権限を定める（design.md 4.11）。
//
// M1 では組み込みのロールだけを名前で付与する。ロールの表とホスト先の独自のロールは M4 で足す。
// 判定は fail-closed：知らないロールは権限を持たない。
package role

import (
	"context"
	"time"

	"github.com/imohiyoko/iam/shared/id"
	"github.com/imohiyoko/iam/shared/port"
)

// 組み込みのロール。
const (
	RealmOwner    = "realm:owner"
	RealmAdmin    = "realm:admin"
	RealmSecurity = "realm:security"
	RealmSupport  = "realm:support"
	RealmBilling  = "realm:billing"
	// NotificationDelivery は配信用のサービスアカウントのロール（権限は notifications:claim に固定。2.4）。
	NotificationDelivery = "system:notification_delivery"
)

// 権限。
const (
	PermNotificationsClaim = "notifications:claim"
	PermSessionsRevoke     = "sessions:revoke"
	PermUsersCreate        = "users:create"
	PermUsersLoginLink     = "users:login_link"
	// PermUsersImport は他の認証基盤の利用者を、パスワードのハッシュごと取り込むこと（ADR 0154）。
	PermUsersImport       = "users:import"
	PermConnectionsManage = "connections:manage"
	PermPIIRead           = "pii:read"
	// PermCredentialsRevoke はユーザーの認証情報の一覧と無効化（4.6）。
	PermCredentialsRevoke = "credentials:revoke"
	// PermSuspensionsRead は停止の一覧（4.7）。
	PermSuspensionsRead = "suspensions:read"
	// PermUsersUpdate はユーザーの有効期間などの変更（4.8）。
	PermUsersUpdate = "users:update"
	// PermUsersRecover は運営者による復旧用リンクの発行（4.12。realm:support の「復旧手続き」）。
	PermUsersRecover = "users:recover"
	// PermSuspensionsAny は realm で足した種別を含む、すべての種別の停止と解除（realm:owner）。
	PermSuspensionsAny = "suspensions:*"
	// PermOrgsCreate は運営者による共有 Org の作成（realm の org_creation に関わらない。4.11）。
	PermOrgsCreate = "orgs:create"
	// PermOrgsRead は Org と Membership の参照。
	PermOrgsRead = "orgs:read"
	// PermOrgsUpdate は Org と Membership の有効期間の変更（4.8）。
	PermOrgsUpdate = "orgs:update"
	// PermOrgsDelete は共有 Org の削除とその取り消し（4.10）。
	PermOrgsDelete = "orgs:delete"
	// PermUsersDelete はユーザーの削除とその取り消し（4.10）。
	PermUsersDelete = "users:delete"
	// PermUsersLegalHold は消去の保留（4.10）。realm:owner だけ。
	PermUsersLegalHold = "users:legal_hold"
	// PermRolesManage は realm 共通の独自のロールと、realm の範囲のロールの付与の管理（運営者ロールの付与を含む。4.11）。
	PermRolesManage = "roles:manage"
	// PermGroupsManage は realm 全体の Group と所属の管理。
	PermGroupsManage = "groups:manage"
	// PermAuthzCheck は他の主体についての判定の問い合わせ（連携先・サービスアカウント向け）。
	PermAuthzCheck = "authz:check"
	// PermClientsManage は連携先（OIDC のクライアント）の登録・変更・削除（5.5）。
	PermClientsManage = "clients:manage"
	// PermSigningKeysRotate は ID トークンの署名鍵のローテーション（9.3）。
	PermSigningKeysRotate = "signing_keys:rotate"
	// PermServiceAccountsManage は汎用サービスアカウントとその認証情報の作成・削除（ADR 0074）。
	PermServiceAccountsManage = "service_accounts:manage"
	// PermRealmsManage は realm の作成・変更と、realm の運営者の作成（複数 realm。ADR 0083）。既定の realm でだけ効く。
	PermRealmsManage = "realms:manage"
	// PermAttributesManage はカスタム属性の定義（ADR 0080）。PermAttributesRead・PermAttributesWrite はユーザーの値。
	PermAttributesManage = "attributes:manage"
	PermAttributesRead   = "attributes:read"
	PermAttributesWrite  = "attributes:write"
	// PermRiskTypesManage は realm のリスクの種類の一覧と境界（ADR 0084）。
	PermRiskTypesManage = "risk_types:manage"
	// PermRiskWrite は評価器によるセッションのリスクの点数の更新（ADR 0084）。サービスアカウントにだけ効く（人が持っても使えない）。
	// realm:owner が持つのは、評価器のサービスアカウントに独自のロールで渡すため（渡すには自分が持っていなければならない）。
	PermRiskWrite = "risk:write"
	// PermRequirementsManage は操作の名前空間ごとの設定（要件と段階の境界。ADR 0084）。resource_type = action_namespace の
	// リソース単位の付与で、1つの名前空間に限れる。
	PermRequirementsManage = "requirements:manage"
	// PermUsersImpersonate は Token Exchange による運営者のなりすまし（フィーチャー impersonation。ADR 0099）。realm:owner だけが
	// 持ち、サポートの担当には独自のロールで渡す。対象のロールの権限をすべて持つことも求める（outranks）。
	PermUsersImpersonate = "users:impersonate"
	// PermUsersApproveImpersonation は、本人の許諾なしの経路（operators）のなりすましの依頼の承認（ADR 0135）。realm:owner だけが
	// 持つ。依頼者と本人は承認できず、承認者にも outranks と step-up を求める。依頼の作成・参照・取り消しは PermUsersImpersonate。
	PermUsersApproveImpersonation = "users:approve_impersonation"
	// PermAuditRead は監査ログの照会とチェーンの検証（ADR 0100）。PermAuditReadClientData は暗号化した IP と User-Agent の全文の復号。
	PermAuditRead           = "audit:read"
	PermAuditReadClientData = "audit:read_client_data"
	// PermEventSubscriptionsManage はイベントの Webhook の購読の管理（ADR 0100）。
	PermEventSubscriptionsManage = "event_subscriptions:manage"
	// 運営者の参照（ADR 0097）。PermUsersRead はユーザーの一覧・検索・詳細と、ユーザーの Membership の一覧。メールアドレスの
	// 表示は別に PermPIIRead が要る。PermSessionsRead はユーザーのセッションの一覧。PermRolesRead・PermGroupsRead は主体の
	// ロールの付与と Group の所属の逆引き。PermConnectionsRead は IdP 接続、PermSigningKeysRead は署名鍵の一覧。
	PermUsersRead       = "users:read"
	PermSessionsRead    = "sessions:read"
	PermRolesRead       = "roles:read"
	PermGroupsRead      = "groups:read"
	PermConnectionsRead = "connections:read"
	PermSigningKeysRead = "signing_keys:read"
	// PermUsersEmails は運営者によるメールの追加（確認の経路 admin）・削除・primary の変更（ADR 0097）。
	PermUsersEmails = "users:emails"
	// PermPersonalAccessTokensManage は realm の Personal Access Token のポリシーの参照と変更（ADR 0109）。ユーザーのトークンの
	// 一覧と取り消しは PermCredentialsRevoke。
	PermPersonalAccessTokensManage = "personal_access_tokens:manage"
	// PermSSFManage は SSF の受信側が信頼する送信側の登録と、送信側のストリームの参照・削除（ADR 0118）。
	PermSSFManage = "ssf:manage"
	// PermPermissionCatalogsManage は連携先の権限のカタログの登録・変更・削除（ADR 0121）。
	PermPermissionCatalogsManage = "permission_catalogs:manage"
	// PermEntitlementsManage は課金のプラン・利用権・シートの割り当ての参照と変更（フィーチャー entitlements。ADR 0131）。
	PermEntitlementsManage = "entitlements:manage"
	// PermTermsManage は規約の版の登録・一覧・取り下げ（フィーチャー terms。ADR 0158）。ユーザーの同意の参照は PermUsersRead。
	PermTermsManage = "terms:manage"
)

// 本人の重要な操作の名前（ADR 0084）。付与は要らず、直近の認証（max_auth_age）に加えて、名前空間 `me` と active な Org の
// 要件を求める（要件 auth_within などで操作ごとに厳しくできる）。
const (
	ActionMeMethods          = "me:methods"  // 認証手段（メール・パスキー・TOTP など）の追加・削除と primary のメールの変更
	ActionMePassword         = "me:password" // パスワードの設定・変更
	ActionMeRecoveryCodes    = "me:recovery_codes"
	ActionMeDelete           = "me:delete"
	ActionMeMerge            = "me:merge"
	ActionMeAcceptManagement = "me:accept_management" // Org の管理下に入る（ADR 0077）
	ActionMeDeleteOrg        = "me:delete_org"        // 共有 Org の削除（4.10）
	ActionMeDeleteManaged    = "me:delete_managed"    // 管理ユーザーのアカウントの削除（11.3、ADR 0076）
	// ActionMePersonalAccessTokens は Personal Access Token の作成（ADR 0109）。
	ActionMePersonalAccessTokens = "me:personal_access_tokens"
	// ActionMeVerifiableCredentials は Verifiable Credential の申し出の作成（ウォレットへの発行。ADR 0119）。
	ActionMeVerifiableCredentials = "me:verifiable_credentials" // #nosec G101 -- 権限の名前で、秘密ではない
	// ActionMeSessions は、自分より先に始まったログインの系列の失効（フィーチャー takeover_response。ADR 0133）。
	ActionMeSessions = "me:sessions"
	// ActionMeImpersonation は、なりすまし（代理ログイン）の依頼の承認（ADR 0135）。
	ActionMeImpersonation = "me:impersonation"
	// ActionMeOrgServiceAccounts は Org のサービスアカウントの変更（フィーチャー org_service_accounts。ADR 0141）。
	ActionMeOrgServiceAccounts = "me:org_service_accounts"
	// ActionMeDataExport は本人のデータの書き出し（フィーチャー data_export。ADR 0160）。
	ActionMeDataExport = "me:data_export"
)

// SuspensionPerm は停止の種別ごとの停止・解除の権限（`suspensions:<category>`。4.11）。
// realm で足した種別は realm:owner（suspensions:*）だけが扱える。
func SuspensionPerm(category string) string { return "suspensions:" + category }

func suspend(categories ...string) []string {
	out := []string{PermSuspensionsRead}
	for _, c := range categories {
		out = append(out, SuspensionPerm(c))
	}
	return out
}

var builtin = map[string][]string{
	RealmOwner: append([]string{PermAuditRead, PermAuditReadClientData, PermEventSubscriptionsManage, PermRealmsManage, PermRiskTypesManage, PermRiskWrite, PermRequirementsManage, PermAttributesManage, PermAttributesRead, PermAttributesWrite, PermServiceAccountsManage, PermClientsManage, PermSigningKeysRotate, PermRolesManage, PermGroupsManage, PermAuthzCheck, PermOrgsCreate, PermOrgsRead, PermOrgsUpdate, PermOrgsDelete, PermUsersDelete, PermUsersLegalHold, PermSessionsRevoke, PermUsersCreate, PermUsersImport, PermUsersUpdate, PermUsersRecover, PermUsersLoginLink, PermConnectionsManage, PermPIIRead,
		PermCredentialsRevoke, PermSuspensionsAny, PermUsersRead, PermSessionsRead, PermRolesRead, PermGroupsRead, PermConnectionsRead, PermSigningKeysRead, PermUsersEmails,
		PermUsersImpersonate, PermUsersApproveImpersonation, PermPersonalAccessTokensManage, PermSSFManage, PermPermissionCatalogsManage, PermEntitlementsManage, PermTermsManage},
		suspend("tos_violation", "customer_request", "security_risk", "billing")...),
	RealmAdmin: append([]string{PermAuditRead, PermAttributesRead, PermAttributesWrite, PermServiceAccountsManage, PermGroupsManage, PermAuthzCheck, PermOrgsCreate, PermOrgsRead, PermOrgsUpdate, PermOrgsDelete, PermUsersDelete, PermSessionsRevoke, PermUsersCreate, PermUsersImport, PermUsersUpdate, PermUsersRecover, PermUsersLoginLink, PermCredentialsRevoke,
		PermUsersRead, PermSessionsRead, PermRolesRead, PermGroupsRead, PermConnectionsRead, PermUsersEmails},
		suspend("tos_violation", "customer_request")...),
	RealmSecurity: append([]string{PermAuditRead, PermAuditReadClientData, PermSessionsRevoke, PermCredentialsRevoke, PermUsersRead, PermSessionsRead, PermRolesRead, PermGroupsRead, PermConnectionsRead, PermSigningKeysRead, PermSSFManage},
		suspend("security_risk")...),
	RealmSupport:         {PermAttributesRead, PermOrgsRead, PermSuspensionsRead, PermUsersRecover, PermUsersRead, PermSessionsRead, PermRolesRead, PermGroupsRead},
	RealmBilling:         append([]string{PermEntitlementsManage}, suspend("billing")...),
	NotificationDelivery: {PermNotificationsClaim},
}

// Known は組み込みのロールかを返す。
func Known(r string) bool { _, ok := builtin[r]; return ok }

// Grant はロールを付与する（realm 全体）。
func Grant(ctx context.Context, tx port.Tx, realmID, roleName string, t port.PrincipalType, principalID string, now time.Time) error {
	return tx.RoleBindings().Create(ctx, port.RoleBinding{ID: id.New(id.RoleBinding), PublicID: id.NewExternal(id.RoleBinding), RealmID: realmID, Role: roleName,
		PrincipalType: t, PrincipalID: principalID, CreatedAt: now})
}
