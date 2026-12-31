# iam

セルフホストできる認証・認可基盤（実験段階）。

- 設計: [docs/design.md](docs/design.md)
- ロードマップ: [docs/roadmap.md](docs/roadmap.md)
- 設計判断の記録（ADR）: [docs/adr/](docs/adr/README.md)
- 運用: [docs/operations.md](docs/operations.md)
- 版と互換性: [VERSIONING.md](VERSIONING.md)、版ごとの変更: [CHANGELOG.md](CHANGELOG.md)
- セキュリティ: [SECURITY.md](SECURITY.md)
- 開発への参加: [CONTRIBUTING.md](CONTRIBUTING.md)
- ライセンス: [Apache-2.0](LICENSE)

足りないものや不具合があれば、気軽に Issue や Pull Request をください（[CONTRIBUTING.md](CONTRIBUTING.md)）。脆弱性は公開の場所に書かず、[SECURITY.md](SECURITY.md) の方法で報告してください。

## 動かす（開発用）

Go 1.27 以上が必要です。

```sh
cp iam.example.yaml iam.yaml
go run ./cmd/iam keys generate -out keys.json
go run ./cmd/iam serve -config iam.yaml
curl localhost:8080/healthz   # 公開 API
curl localhost:8081/healthz   # 管理 API
```

本人の画面（`/account/`）と運営者の画面（管理のリスナーの `/console/`。[ADR 0145](docs/adr/0145-admin-console-oidc-bff.md)）は、Node 22 以上でビルドしてから埋め込みます（[ADR 0144](docs/adr/0144-account-screens-with-shared-ui.md)）。
ビルドしないまま動かすと、画面のパスだけが 503 を返します（API とログイン画面は変わりません）。

```sh
(cd web/account && npm ci && npm run build)   # server/app/accountweb に出力する
(cd web/console && npm ci && npm run build)   # server/app/consoleweb に出力する
```

## 端末からログインする（利用者の CLI）

`iam-cli` は、利用者が端末からログインして API を呼ぶためのトークンを受け取る CLI です（[ADR 0151](docs/adr/0151-user-cli.md)、準備は [docs/operations.md](docs/operations.md) の 8 章）。

```sh
go build -o iam-cli ./cmd/iam-cli
# 最初に 1 回。-client-id は運営者から受け取る（login -browser と token に要る）
./iam-cli profile set -url https://id.example.com -email you@example.com -client-id cli_…
./iam-cli login              # パスワード（OS の保管庫に預ける）とワンタイムコード
./iam-cli login -browser     # passkey・会社の SSO など
curl -H "Authorization: Bearer $(./iam-cli token)" https://api.example.com/…
```

## 設定をコードから変える

管理 API を Go から呼ぶ SDK が [sdk](sdk/README.md) にあります。連携先・ロール・会社などを、今の内容と比べて違うところだけ直せます。
Terraform・OpenTofu からは [プロバイダ](cmd/terraform-provider-iam/README.md) で使えます。

## 構成を選んでビルドする

使うフィーチャーとアダプタだけを含むバイナリは `iam build` で作ります（[build/minimal.yaml](build/minimal.yaml) が例）。

```sh
cd cmd/iam
go run . build -f ../../build/minimal.yaml -o iam
cd ../..
docker build --build-arg BUILD_SPEC=build/minimal.yaml -t iam:minimal .   # リポジトリの直下で
```

自分でビルドしたバイナリを人に配るときは、依存先のライセンス文も一緒に渡します。公式イメージ（`/usr/share/iam/`）とリリースには `THIRD_PARTY_LICENSES.txt` として入っています。

```sh
# 画面をビルドしていなければ -web は要りません
go run ./scripts/licenses -o THIRD_PARTY_LICENSES.txt \
  -web server/app/accountweb/assets/licenses.txt -web server/app/consoleweb/assets/licenses.txt cmd/iam/iam
```

## テスト

アダプタは別の Go モジュールなので、モジュールごとに実行します。

```sh
scripts/modules.sh go test -race ./...
```
