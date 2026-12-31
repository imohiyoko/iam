# 版と互換性

版の付け方・壊れる変更の定義・版の出し方は、全リポジトリに共通の [imohiyoko-go の VERSIONING.md](https://github.com/imohiyoko/imohiyoko-go/blob/main/VERSIONING.md) に沿う。ここには、このリポジトリで約束するものだけを書く。

| 約束するもの | CI が比べるか |
|---|---|
| 公開 API と管理 API（[`api/public.yaml`](api/public.yaml)・[`api/admin.yaml`](api/admin.yaml)） | はい |
| トークン・UserInfo・イントロスペクションのクレームの名前 | はい（一覧） |
| Webhook の本文（通知・フック・プッシュ・イベント）の項目と、監査ログのイベントの種類 | はい（一覧） |
| 設定ファイルの項目、フィーチャーの名前、`iam`・`iam-cli` のコマンドと引数 | はい（一覧） |
| OIDC・SAML・SCIM などの標準の口 | 一部（[適合試験](docs/oidc-conformance.md)） |
| 管理 API の Go の SDK（[`sdk`](sdk/README.md)）の公開 API | はい |
| Terraform・OpenTofu のプロバイダ（[`cmd/terraform-provider-iam`](cmd/terraform-provider-iam/README.md)）のリソースと項目の名前 | いいえ（まだ出していない） |
| 上の一覧に出ないこと：値の意味、監査ログの `details` の中身、アダプタごとの設定、コマンドの出力 | いいえ |
| 保存したデータ。1 つ前の版のバイナリが同じデータで動く（[docs/operations.md](docs/operations.md) の 3 章） | いいえ |

「一覧」は [`api/contracts.txt`](api/contracts.txt)。コードから作り（`go run ./scripts/contracts`）、CI がコードと合っているかと、消えた・型の変わった行が無いかを確かめる。壊れる変更があれば、[CHANGELOG.md](CHANGELOG.md) の「未公開」に「**変更**：」の行を足すまで通らない。

「いいえ」のものは、変えるときに人が見て、壊れるなら [CHANGELOG.md](CHANGELOG.md) に書く。

`sdk` のほかの Go のパッケージ（保存先などのポートを含む）は、v0 のあいだは約束しない。機能を足すたびに変わるため。アダプタを自分で作るなら、使う版を固定する。v1 にするときに、ポートの形を決めて約束に入れる（[docs/roadmap.md](docs/roadmap.md) の「v1.0 の条件」）。CI で比べるには、`ci.yml` の `breaking` の `-go` に `./shared/port` を足す。

タグを付けるのは本体のモジュール（`github.com/imohiyoko/iam`）だけ。アダプタとコマンドのモジュールは `go get` では入れられないので、Release のバイナリかイメージ、または `iam build` を使う。
