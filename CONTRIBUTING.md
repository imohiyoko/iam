# 開発への参加

iam に足りないもの、困ったこと、直したほうがよいところがあれば、気軽に Issue や Pull Request をください。小さな誤字の直しも歓迎します。日本語でも英語でもかまいません（Issues and pull requests in English are welcome）。

**脆弱性だけは、公開の Issue や Pull Request に書かないでください。** 報告の方法は [SECURITY.md](SECURITY.md) にあります。

## Issue

- **足りない機能**：何をしたいのか、今はどこで困っているのかを書いてください。作り方の案は無くてもかまいません
- **不具合**：使っている版（コミット）、構成、再現の手順、期待した結果と実際の結果を書いてください。ログや設定を貼るときは、鍵・トークン・個人情報を消してください

## Pull Request

- 小さな直しは、Issue なしでそのまま送ってください
- 大きな機能や、API・設定・保存の形が変わるものは、先に Issue で相談してください。作ったあとで方針が合わないことを防ぐためです
- 1 つの Pull Request には 1 つの目的だけを入れ、何を・なぜ変えたかを書いてください
- 振る舞いを変えたら、テストと文書も一緒に直してください
- CI が通り、メンテナーのレビューが済んだらマージします

## 手元での確かめ方

Go 1.27.3 以上が必要です。アダプタは別の Go モジュールなので、`scripts/modules.sh` でモジュールごとに実行します。

```sh
scripts/modules.sh go vet ./...
scripts/modules.sh go test -race ./...
gofmt -l .   # 何も出なければよい
```

PostgreSQL と Redis のアダプタの契約テストは、接続先を渡したときだけ動きます（無ければ飛ばします）。アダプタを変えたら、設定してからテストを動かしてください。

```sh
export IAM_TEST_POSTGRES='postgres://iam:iam@127.0.0.1:5432/iam?sslmode=disable'
export IAM_TEST_REDIS='redis://127.0.0.1:6379/0'
scripts/modules.sh go test -race ./...
```

画面（`web/account`・`web/console`）を変えたら、Node 22 以上で `npm ci && npm run build` が通ることも確かめてください。CI ではほかに、staticcheck・gosec・govulncheck、生成コードの一致、最小構成のビルド、ベンチマークを確かめます。

## このリポジトリの決まり

- 設計上の重要な判断は ADR に残します。決まりは [docs/adr/README.md](docs/adr/README.md)、今の仕様は [docs/design.md](docs/design.md)
- 新しいフィーチャーは既定でオフにします。機能の範囲は [docs/scope.md](docs/scope.md)、順番は [docs/roadmap.md](docs/roadmap.md)
- 生成コード（sqlc・oapi-codegen）は手で直さず、定義を直して作り直します。コマンドは [.github/workflows/ci.yml](.github/workflows/ci.yml) の `generated` にあります

## ライセンス

送ってもらった変更は、このリポジトリと同じ [Apache License 2.0](LICENSE) で提供されるものとして扱います（同ライセンスの第 5 条）。別の契約書（CLA）への署名は要りません。ほかから持ってきたコードを含むときは、出どころとライセンスを Pull Request に書いてください。
