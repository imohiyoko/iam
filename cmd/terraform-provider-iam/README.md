# iam の Terraform / OpenTofu プロバイダ

連携先・ロール・会社などの設定をコードで持ち、`plan` で違いを見てから `apply` で反映する。考え方は [ADR 0171](../../docs/adr/0171-terraform-provider.md)、全リソースの項目は [RESOURCES.md](RESOURCES.md)、始め方の例は [example](example/main.tf)。

## 入れる

レジストリにも Release にも、まだ出していない。ビルドして、`tofu`・`terraform` に場所を教える。

```sh
cd cmd/terraform-provider-iam && go build -o ~/.local/lib/iam-provider/terraform-provider-iam .
cat > ~/.tofurc <<EOF   # terraform なら ~/.terraformrc
provider_installation {
  dev_overrides { "imohiyoko/iam" = "$HOME/.local/lib/iam-provider" }
  direct {}
}
EOF
```

この入れ方では `init` は要らない（ほかのプロバイダやモジュールを使わないとき）。

## つなぐ

```hcl
terraform {
  required_providers {
    iam = { source = "imohiyoko/iam" }
  }
}

provider "iam" {
  base_url = "https://iam-admin.example.com" # 管理 API。環境変数 IAM_ADMIN_URL でもよい
}
```

認証は次のどれか 1 つ。コードには書かず、環境変数で渡す。

| 使うところ | 環境変数 |
|---|---|
| CI（鍵を置かない。おすすめ） | `IAM_SUBJECT_TOKEN_FILE`（基盤が出した JWT のファイル）。結び付けが 1 つに決まらなければ `IAM_CLIENT_ID` も |
| サービスアカウントの client_secret | `IAM_CLIENT_ID`・`IAM_CLIENT_SECRET` |
| API キー | `IAM_API_KEY` |

既定でない realm を扱うときは、`base_url` をその realm の URL（`…/realms/<slug>` か、realm のホスト名）にする。

## 今あるものを取り込む

`import` ブロックで取り込む。ID の形は [RESOURCES.md](RESOURCES.md) にある。

```hcl
import {
  to = iam_client.shop
  id = "cli_…"
}
```

コードは書かなくてもよい。`tofu plan -generate-config-out=generated.tf` が今の設定から書き出す。
iam が返さない `iam_org` の `owner_id` と、`iam_connection` の `client_secret`・`preset` は空で書き出されるので、値を書き足す。

取り込んだ後の `plan` には、違いだけが出る。省いた項目が iam の既定の値と同じとき、配列の順番や URL・証明書の書き方だけが違うときは、差分にならない。
例外は iam が返さない項目（`iam_connection` の `client_secret` と `preset`、`iam_org` の `owner_id`）と、書いても効かない項目。state に入れるための更新が 1 回出る。
`iam_connection` では、このとき `client_secret` を書いた値に置き換える。

## 知っておくこと

- **state に秘密が入る。** `iam_client` の `client_secret`、`iam_service_account_credential` の `secret`、`iam_event_subscription` の `secret`、書いた `client_secret`。state は暗号化する（OpenTofu の state の暗号化など）
- **会社とサービスアカウントは、名前を変えると作り直しになる。** iam に変更の口が無いため。`lifecycle { prevent_destroy = true }` を付ける
- **いつも 1 つある設定**（`iam_org_settings`・`iam_personal_access_token_policy` など）は、最初の `apply` で今の内容を置き換える。もう決めてあれば `plan` が警告する。コードから消すと既定に戻る
- **`iam_realm` と `iam_risk_type`** は、コードから消しても iam に残る。`slug` と `name` は後から変えられない。`iam_realm` で省いた項目は、今のまま変えない
- 作成の途中で通信が切れると、できたのに state に無いことがある。連携先・会社・サービスアカウントは同じ名前で 2 つ作れるので、画面で確かめてから `import` する

## テスト

```sh
go test ./...                                  # 値の変換と schema
IAM_TEST_TOFU=$(command -v tofu) go test ./... # 本物の iam と tofu（terraform でもよい）で、作成・取り込み・変更・削除を通す
go test -run TestGenerated -update .           # SDK の型や説明が変わったとき、RESOURCES.md などを書き直す
```
