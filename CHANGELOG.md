# 変更の記録

書き方と版の付け方は [VERSIONING.md](VERSIONING.md)。

## 未公開

- 管理 API の Go の SDK を足した（[sdk](sdk/README.md)、ADR 0170）。設定をコードで管理する道具の土台で、連携先・ロール・会社などを同じ形で作成・比較・変更できる
- iam の設定をコードで管理する Terraform・OpenTofu のプロバイダを足した（[cmd/terraform-provider-iam](cmd/terraform-provider-iam/README.md)、ADR 0171）。今ある設定も取り込める。レジストリと Release にはまだ出していない
- **変更**：本人の画面（`/account/`）と運営者の画面（`/console/`）が、ブラウザの言語に合わせて日本語か英語で出るようにした。今までは常に日本語だった。ログインの画面と同じく、どちらでもなければ英語（ADR 0167）
- 読むだけの処理（イントロスペクション、UserInfo、認可の判定、一覧など）が、書き込みの順番を待たずに同時に進むようにした。インスタンスを足すと読み取りが速くなる。書き込みも、PostgreSQL との往復を減らして速くした（ADR 0166）
- **変更**：メトリクス `iam_storage_transaction_wait_seconds`・`iam_storage_transaction_duration_seconds`・`iam_storage_transactions_in_flight` に、ラベル `kind`（`write`・`read`）を足した。アラートは [docs/prometheus-alerts.yaml](docs/prometheus-alerts.yaml) のものに替える
- **変更**：保存先のポート（`port.Storage`・`entitlements.Store`）に、読むだけのトランザクション `View` を足した。アダプタを自分で作っているなら実装が要る
- 設定の例（`iam.example.yaml`）の、監査ログの出力先・SMS・プッシュの書き方を直した。書いてあったとおりに `options:` の下に置くと、起動しなかった
- OpenID Foundation の公式の適合試験を `conformance/` で動かせるようにし、見つかった不適合を直した（[docs/oidc-conformance.md](docs/oidc-conformance.md)、ADR 0168・0169）
- PKCE を送れない RP を繋げるよう、機密の連携先ごとに PKCE の必須を外せるようにした（`pkce_optional`。既定は必須のまま）
- ログイン画面から、ログインせずに連携先に戻れるようにした（`access_denied`）。ログイン画面のテンプレートを差し替えているなら、`{{.Cancel}}` のリンクを足すと出る
- 使用済みの認可コードがもう一度来たら、そのコードから出したトークンも失効させ、監査ログに `oidc.code_reused` を残すようにした
- PAR の `request_uri` を、認可コードを出すまで何度でも開けるようにした。ログイン画面を再読み込みしてもログインを続けられる
- `request` と、受けない `request_uri` のエラーを、画面ではなく連携先の `redirect_uri` に返すようにした
- **変更**：FAPI 2.0 の連携先の client assertion は、`aud` が issuer と同じ 1 つの文字列のときだけ受ける（最終版 5.3.2.1）。エンドポイントの URL や配列を入れている連携先は、issuer に直す
- passkey の登録とログインで、頼んでいない拡張の結果を足すブラウザやパスワード管理のソフトを断らないようにした（結果は使わない）
- 脅威モデル（[docs/threat-model.md](docs/threat-model.md)）を足した。守るもの、対策、守れないもの、不変条件とそれを守るテストを書いた
- DB を書いたときと違う KeyStore の鍵では、起動を断るようにした。今までは起動でき、バックアップから戻すときに鍵を取り違えると、別の鍵のデータが混ざった
- 運用文書に、本番に出す前の確認、バックアップと復元の訓練、事故のときの手順、Redis の冗長化を足した（[docs/operations.md](docs/operations.md) 11〜14 章）

## v0.1.1（2026-12-30）

- ロック（停止）を、パスワードの変更で本人が外せるようにした（`self_release` の `password_changed`）。長さを `duration_seconds` で秒から指定できるようにした
- Release に、バイナリ・利用者の CLI・署名・SBOM を付けた。v0.1.0 の Release には付いていない（イメージは出ている）

## v0.1.0（2026-12-30）

最初の版。実験段階で、第三者の監査は受けていない（[SECURITY.md](SECURITY.md)）。

- ログイン：パスワード、passkey、メールのコード、TOTP、外部の IdP（OIDC・SAML・LDAP など）
- 連携：OpenID Connect・OAuth 2.0、SAML の IdP、SCIM、Shared Signals
- 認可：ロール・Group・条件付きの付与、会社（Org）、プランとシート
- 運用：PostgreSQL・SQLite・Redis、KMS、SMTP、メトリクス、監査ログ、ほかの基盤からの取り込み
- 本人の画面と運営者の画面は、できているところまで（足りない操作は API で行う）
- **変更**：Org のログインポリシーの `min_aal`・`require_passkey`・`deny_restricted_authenticators` が、ログイン中のセッションと発行済みのトークンにも効く（ADR 0165）。設定している Org では、足りない認証の人は入り直しになる
- 自分の今の認証が満たさないログインポリシーを、本人の API で設定すると `409 login_policy_lockout`
- イントロスペクションに認証の強さ `aal`（0〜3）を足した（フィーチャー `acr`）
- 本人の画面（`/account/`）で、passkey・認証アプリ・パスワード・リカバリーコード・メールアドレスを変えられるようにした。画面はフィーチャーが無くても配る（ADR 0162）
- ログインの途中の 2 要素目の登録と、ログインできないときの復旧を、本人の画面でできるようにした（ADR 0163）
- 運営者の画面（`/console/`）で、アプリ（OIDC の連携先）の登録と使える人の絞り込み、会社の作成と削除、権限の付与とロールの作成をできるようにした

配るものは、コンテナイメージ（全部入りと最小構成）、Linux のバイナリ、利用者の CLI（Linux・macOS・Windows）。署名・SBOM・来歴を付けている。
