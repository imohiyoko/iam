# 変更の記録

書き方と版の付け方は [VERSIONING.md](VERSIONING.md)。

## 未公開

- ロック（停止）を、パスワードの変更で本人が外せるようにした（`self_release` の `password_changed`）。長さを `duration_seconds` で秒から指定できるようにした

## v0.1.0（2026-12-30）

最初の版。実験段階で、第三者の監査は受けていない（[SECURITY.md](SECURITY.md)）。

- ログイン：パスワード、passkey、メールのコード、TOTP、外部の IdP（OIDC・SAML・LDAP など）
- 連携：OpenID Connect・OAuth 2.0、SAML の IdP、SCIM、Shared Signals
- 認可：ロール・Group・条件付きの付与、会社（Org）、プランとシート
- 運用：PostgreSQL・SQLite・Redis、KMS、SMTP、メトリクス、監査ログ、ほかの基盤からの取り込み
- 本人の画面と運営者の画面は、できているところまで（足りない操作は API で行う）

配るものは、コンテナイメージ（全部入りと最小構成）、Linux のバイナリ、利用者の CLI（Linux・macOS・Windows）。署名・SBOM・来歴を付けている。
