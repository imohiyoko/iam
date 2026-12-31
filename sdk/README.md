# iam の SDK

[`admin`](admin) は、iam の管理 API を Go から呼ぶ SDK。設定をコードで管理する道具（[Terraform・OpenTofu のプロバイダ](../cmd/terraform-provider-iam/README.md)など）の土台にする。考え方は [ADR 0170](../docs/adr/0170-admin-sdk.md)。

```sh
go get github.com/imohiyoko/iam/sdk/admin
```

```go
c, err := admin.New(admin.Config{
    BaseURL: "https://iam-admin.example.com",
    Auth:    admin.ClientCredentials(id, secret), // CI なら、鍵の要らない admin.WorkloadIdentity
})

want := admin.ClientInput{Name: "Shop", RedirectUris: []string{"https://shop.example.com/cb"}, TokenEndpointAuthMethod: "client_secret"}
clients := c.Clients()

out, err := clients.Create(ctx, want)       // out.ClientSecret はここでだけ返る
have, err := clients.Get(ctx, out.ClientId) // 無ければ admin.IsNotFound(err)
diff, err := clients.Diff(want, have)       // 同じなら空。diff[i].Replace は、作り直しが要る項目
have, err = clients.Update(ctx, out.ClientId, want)
err = clients.Delete(ctx, out.ClientId)     // もう無くても nil

// 無ければ作り、違えば直し、同じなら何もしない
out, outcome, err := clients.Ensure(ctx, func(c admin.Client) bool { return c.Name == "Shop" }, want)
```

| 種類 | 呼び方 | 変更 | 補足 |
|---|---|---|---|
| 連携先（OIDC） | `Clients` | できる | |
| ロール・付与 | `Roles`・`RoleBindings` | ロールだけ | 付与は作り直す |
| Group とメンバー | `Groups`・`GroupMembers` など | できる | |
| 会社とドメイン | `Orgs`・`OrgDomains` | できない | 削除は予約 |
| カスタム属性 | `Attributes` | できる | 型と暗号化は作り直す |
| サービスアカウント | `ServiceAccounts` | できない | 鍵は `ServiceAccountCredentials` |
| 外部の IdP | `Connections` | できる | 作成と変更は OIDC・OAuth だけ |
| イベントの Webhook | `EventSubscriptions` | できる | |
| 権限のカタログ | `PermissionCatalogs` | できる | |
| 自前の API | `OAuthResources` | できる | |
| SAML・WS-Federation の連携先 | `SAMLServiceProviders`・`WSFedRelyingParties` | できる | |
| CI などの発行者 | `WorkloadIdentityProviders`・`WorkloadIdentityBindings` | 発行者だけ | |
| realm | `Realms` | できる | 削除できない。省いた項目は今のまま |
| 1 つだけある設定 | `OrgSettings`・`AppAccess`・`ActionNamespace`・`RiskType`・`PersonalAccessTokenPolicy`・`TokenExchange` | できる | `Get`・`Put`・`Diff`・`Ensure` |

ほかの操作は `c.Do(ctx, method, path, in, out)` で呼ぶ。型は [`api/admin.yaml`](../api/admin.yaml) から作ってある。
