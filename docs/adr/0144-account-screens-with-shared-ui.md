# 0144. 本人と運営者の画面は共通の部品 imohiyoko-ui で作り、CI と Dockerfile でビルドしてバイナリに埋め込む。ログイン画面は今のまま

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 2.5、[0008](0008-hosted-login-and-api.md)、[0083](0083-multi-realm.md)、[0089](0089-enterprise-full-scope.md)、
  [0129](0129-account-management-module.md)、[0132](0132-access-history.md)、[0133](0133-takeover-response.md)

## 背景

本人のアクセス履歴（0132）は API だけで、本人が見る画面が無い。運営者の管理の画面も無い（0089 でフィーチャーとして入れることにした）。

これまでの画面はホスト型のログイン画面だけで、素の HTML・JS・CSS を `go:embed` で配り、作り込まない（2.5、0008）。一覧・絞り込み・
続きを読む・確認のダイアログを持つ画面を同じ書き方で作ると、キーボードと読み上げの扱い、エラーの出し方を画面ごとに書くことになる。

同じ作者のサービスで共通に使う画面の部品 [imohiyoko-ui](https://github.com/imohiyoko/imohiyoko-ui)（React と React Aria Components、
WCAG 2.2 AA、見え方 5 種類の配色）ができた。決まりは「画面は静的にビルドして Go のバイナリに入れ、ログイン・セッション・権限の判定は
Go の側に置き、画面は API を呼ぶだけにする」である。

0129 と 0132 は、本人と運営者の画面を first_party の連携先として作るとしていた。

## 決定

### 作り

- 本人の画面と運営者の画面は imohiyoko-ui で作る。ホスト型のログイン画面（`/login`）・ログアウトの確認・承認の画面は今のまま
  （作り込まない、テンプレートの差し替え。2.5）
- 画面のソースは `web/<画面>/`（いまは `web/account/`）に置き、ビルドしたものを `server/app/<画面>web/` に出して `go:embed` で入れる。
  ビルドしたファイルはコミットしない
- ビルドは CI（ジョブ `web`）、Dockerfile（node のステージ）、リリースのバイナリのジョブで行う。Node でビルドせずに `go build`
  したバイナリでは、画面のパスは 503 で「ビルドされていない」と返す（API・ログインは変わらない）。開発では
  `cd web/account && npm ci && npm run build` してから `go build` する
- imohiyoko-ui の版は `web/account/package.json` で Release の `.tgz` を版ごとに指す。上げるのは package.json と lock の変更だけ

### 本人の画面（`/account/`）

- 公開のリスナーで、ホスト型のログイン画面と同じオリジンに置く。別の連携先にはしない（0129・0132 の「first_party の連携先」を
  これで置き換える）。連携先の登録もトークンの受け渡しも要らず、`__Host-iam_session` の Cookie と公開 API（`/v1/me/…`）を
  そのまま使う。画面のための別の API は作らない
- 書き込み（後続のセッションの失効など）は公開 API の `CrossOriginProtection` がそのまま CSRF を防ぐ
- 画面がログイン切れ（401）で送る `/auth/login?return_to=…`（imohiyoko-ui の決まり）は、戻り先を同じオリジンのパスに限って
  （`safeReturnTo`）ホスト型のログイン画面に 303 で回す
- realm を `/realms/{slug}` で指すとき（0083）は、画面が自分の URL から接頭辞を求めて API とログインに付ける
- いまの中身はアクセス履歴だけなので、フィーチャー `access_history` が動いていなければ `/account/` は 404
- CSP はログイン画面と同じ（`script-src 'self'`・`style-src 'self'`）。React Aria が足す `<style>`（押せる要素の `touch-action`）は
  CSP が止めるので、同じ規則を画面の CSS に書き、React Aria が足さないように同じ id の要素を置く

### 運営者の画面

- 管理のリスナーだけで配り、IAM が BFF になる（運営者のセッションのトークンはサーバーに置き、画面は管理 API の経路をそのまま通す）。
  ログインの受け渡しの方法は [0145](0145-admin-console-login-handoff.md)

## 結果

- 本人と運営者の画面が、キーボード・読み上げ・配色・エラーの出し方を部品から受け取る。ほかのサービスと見た目と操作がそろう
- iam のビルドに Node（22 以上）が加わる。Go だけでビルドしたバイナリには画面が入らない（`iam build` も、手元で画面を
  ビルドしてから実行すれば入る）
- 画面の JS は React と React Aria で約 520 kB（gzip で約 160 kB）になる。1 画面なので分割しない
- 画面のサプライチェーン（npm の依存）が増える。版を固定し、lock を CI の `npm ci` で使う

## 検討した代替案

- ログイン画面と同じ素の HTML・JS で書く：部品のアクセシビリティの扱いを画面ごとに書き直すことになり、ほかのサービスとそろわない
- ビルドしたファイルをコミットする：Go だけでビルドできるが、差分が読みにくく、ソースとずれうる
- 本人の画面を別の連携先（別のアプリ）にする：連携先の登録とトークンの受け渡しが要るのに、得るものが無い
