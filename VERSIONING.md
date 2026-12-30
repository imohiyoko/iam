# 版と互換性

版の付け方・壊れる変更の定義・版の出し方は、全リポジトリに共通の [imohiyoko-go の VERSIONING.md](https://github.com/imohiyoko/imohiyoko-go/blob/main/VERSIONING.md) に沿う。ここには、このリポジトリで約束するものだけを書く。

| 約束するもの | CI が比べるか |
|---|---|
| 公開 API と管理 API（[`api/public.yaml`](api/public.yaml)・[`api/admin.yaml`](api/admin.yaml)） | はい |
| OIDC・SAML・SCIM などの標準の口と、トークンのクレーム | いいえ |
| Webhook の本文（通知・フック・イベント）と監査ログの形 | いいえ |
| 設定ファイルと、`iam`・`iam-cli` のコマンド | いいえ |
| 保存したデータ。1 つ前の版のバイナリが同じデータで動く（[docs/operations.md](docs/operations.md) の 3 章） | いいえ |

「いいえ」のものは、変えるときに人が見て、壊れるなら [CHANGELOG.md](CHANGELOG.md) に書く。

Go のパッケージ（保存先などのポートを含む）は、v0 のあいだは約束しない。機能を足すたびに変わるため。アダプタを自分で作るなら、使う版を固定する。v1 にするときに、ポートの形を決めて約束に入れる（[docs/roadmap.md](docs/roadmap.md) の「v1.0 の条件」）。

タグを付けるのは本体のモジュール（`github.com/imohiyoko/iam`）だけ。アダプタとコマンドのモジュールは `go get` では入れられないので、Release のバイナリかイメージ、または `iam build` を使う。
