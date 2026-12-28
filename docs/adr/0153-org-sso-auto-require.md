# 0153. Org が最初の SSO をつないだら、だれも締め出さないと確かめられた時点で require_sso を自動でオンにする

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 11.3、[0069](0069-org-login-policy.md)、[0076](0076-org-managed-users.md)、[0077](0077-org-sso.md)、[0118](0118-shared-signals-framework.md)

## 背景

従業員用の iam を SaaS の「自社」Org の SSO にする構成（ADR 0077）を試した。退職者を従業員用の iam で止めても、Org が
ログインポリシーの `require_sso` を付け忘れていると、SaaS 側の管理ユーザーはメールのコードでログインし続けられた。
Org の SSO を入れる会社のほとんどは「SSO 以外では入れない」ことを期待しているのに、既定がオフで、付け忘れると穴が残る。

一方で、`require_sso` は Org のメンバー全員にかかる。SSO でログインできない人（個人ユーザーのオーナー、SSO をまだ一度も
通っていない管理ユーザー）がいるのにオンにすると、その人は Org に入れなくなる。設定を間違えた会社が自分を締め出しうる。

## 決定

- Org が最初の connection（OIDC・SAML・LDAP）を置いたとき、Org の設定に段取りの印 `require_sso_auto: pending` を残す
  （API には出さない）。`require_sso` がもうオンなら `done`
- その Org の connection でのログインが通るたびに、印が `pending` なら確かめる。active なメンバー全員が、その Org の connection の
  有効な外部 ID を持つ（全員が SSO でログインできる）ときに限り、`require_sso` をオンにして印を `done` にする。
  監査ログ `org.login_policy.require_sso_auto_enabled`（actor は system）
- 確かめられなければ何も変えず、次の SSO のログインで確かめ直す。一度も SSO が通っていない（設定を間違えている）間はオンにならない
- 見るメンバー・外部 ID が 2000 を超える Org では自動ではオンにしない（ログインのたびに大きな Org を舐めないため）
- 印が `done` になったら二度と自動では変えない。Org が自分で `require_sso` をオンにしても `done`。Org はいつでもオフにでき、
  オフにしたあとで SSO のログインがあっても、connection を消して置き直しても戻さない
- 印の無い Org（この変更より前に connection を置いたもの）は変えない
- フィーチャー `org_login_policy` か `org_managed_users` が止まっていれば何もしない

## 結果

- 社員が全員 SSO で入れるようになった時点で、メールのコードなど SSO 以外のログインが閉じる。退職者を上流で止めれば、
  SaaS 側にも入れない（SSF の通知と合わせて二重に止まる）
- 個人ユーザーのオーナーが残っている Org や、SSO を通っていない管理ユーザーがいる Org では自動ではオンにならない。
  その Org は今までどおり自分で `require_sso` を決める
- 招待中（invited）のメンバーは数えない。オンになったあとで受け入れた人は SSO でなければ Org に入れない（`policy.require_sso`）

## 検討した代替案

- connection を置いた時点でオンにする：設定を間違えていると、だれも SSO で入れず、SSO 以外も閉じる
- 最初の SSO のログインが通った時点で無条件にオンにする：個人ユーザーのオーナーなど、SSO で入れない人を締め出す
- `require_sso` を管理ユーザーだけにかける：今オンにしている Org の動きが変わる
