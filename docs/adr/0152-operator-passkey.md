# 0152. 運営者の操作には、この iam に登録した passkey での認証を求める

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 4.11、[0077](0077-org-sso.md)、[0084](0084-auth-context-and-risk-in-authz.md)、[0109](0109-personal-access-tokens.md)、[0145](0145-admin-console-oidc-bff.md)

## 背景

自社の従業員のための iam と、自社が提供する SaaS の iam を分けて動かし、SaaS の「自社」Org のログイン先を従業員用の iam に
する構成（ADR 0077 の Org の SSO）を試した。運営者（realm の範囲のロールを持つ人）が自社 Org の管理ユーザーだと、従業員用の iam で
ログインしただけのセッション（`amr` は `fed`）で SaaS の管理 API を使えた。管理 API が確かめていたのは直近の認証（`max_auth_age`）
だけだった。従業員用の iam が破られると、SaaS の全顧客のデータまで届く。

## 決定

- 設定 `security.operator.require_passkey`（既定は真）。真なら、ユーザーのセッションと運営者の画面のトークンで管理 API を使うには、
  その認証の `amr` に `hwk`（この iam に登録した passkey）を求める。満たさなければ `401 passkey_required`
- 上流の IdP の passkey（`fed:hwk`。ADR 0084）は数えない。リンク・メールのコード・パスワード・外部 IdP だけのセッションでは通さない
- Personal Access Token（ADR 0109）は管理 API で passkey を見ないので、運営者の権限（realm の範囲の権限。`role.RealmOnly`）を
  スコープに含む PAT の発行に、passkey で認証したセッションを求める（`401 passkey_required`）。それ以外のスコープの PAT は今までどおり
- サービスアカウントは変えない（人のログインではないため）
- 最初の運営者は今までどおり `iam operator create` のリンクでログインする。ホスト型のリンクの画面（`/login/link`）は、ログインの
  あとで passkey の登録を勧め、登録したらその passkey でログインし直す。ホスト型ログイン画面（`/login`）に「passkey でログイン」を
  置く（passkey を使える realm だけ）。CLI はその手順を表示する
- ホスト型ログイン画面は2要素目の passkey も確かめる（passkey を持つ人がリンクやメールのコードでログインしたとき）。
  今までは「アプリで passkey で確認してください」と出すだけで、画面ではログインを終えられなかった
- 運営者の画面は、管理 API が `401 passkey_required` を返したらログインへ自動では送らない（同じログインが使い回されて
  回り続けるため）。「passkey でのログインが要ります」と出し、`/console/auth/login?passkey=1` でログインし直す道を出す。
  BFF は `passkey=1` なら `prompt=login` を付け、今のログインを使い回さない
- 運営者（realm の範囲の権限を持つ人）が passkey を足すには、その認証の `amr` に `hwk`（今の passkey）か `link`（運営者が渡した
  ログイン用リンク・復旧用リンク）を求める（`401 passkey_required`。方式専用のパスと汎用の `/v1/me/credentials/passkey:*` の両方）。
  上流の IdP を破った人が、上流のセッションで運営者本人の passkey を足し、それでログインして管理 API に届く道を塞ぐ。
  運営者でない人と、passkey 以外の方式は変えない

## 結果

- 上流の IdP が破られても、運営者の操作には SaaS 側の passkey が要る。普段の社員としてのログイン（自社 Org の SSO）は変わらない
- 運営者は SaaS 側にも passkey を登録する手間がかかる。passkey を失ったら、ほかの運営者がログイン用リンク
  （`/v1/admin/users/{id}:login_link`）を渡すか、`iam operator create` で作り直す（運用の 7 章）。リンクのセッションなら passkey を足せる
- 既存の構成で運営者がリンクやパスワードだけで管理 API を使っていたなら、passkey を登録するまで管理 API を使えない。
  当面戻すなら `security.operator.require_passkey: false`

## 検討した代替案

- 運営者を Org の管理ユーザーにできないようにする：運営者が SSO で入れず、従業員用と別のアカウントが要る。手間が大きい
- 名前空間の要件（ADR 0084）で `amr_has(hwk)` を運営者が設定する：設定し忘れると穴が残る
- 運営者用の iam をもう1つ置く：動かす iam が3つになり、運営者の画面が自分の issuer にしかログインできない今の作りを変える
