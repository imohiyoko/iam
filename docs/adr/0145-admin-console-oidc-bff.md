# 0145. 運営者の画面は管理のリスナーの OIDC クライアント（BFF）にし、認可コード + PKCE で管理 API に向けたトークンを受ける

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 4.11、5.1、5.2、[0048](0048-operator-bootstrap-and-admin-auth.md)、[0066](0066-oidc-authorization-code-flow.md)、
  [0089](0089-enterprise-full-scope.md)、[0091](0091-process-roles.md)、[0093](0093-acr-aal-step-up.md)、
  [0112](0112-par-and-resource-indicators.md)、[0113](0113-sender-constrained-tokens.md)、[0133](0133-takeover-response.md)、
  [0144](0144-account-screens-with-shared-ui.md)

## 背景

運営者の画面（フィーチャー `admin_console`）は、管理のリスナーだけで配り、IAM が BFF になって管理 API の経路をそのまま通す（0144）。
管理 API は、運営者のセッションのトークン・PAT・サービスアカウントだけを受ける（0048、0109）。運営者のセッションには直近の認証
（`max_auth_age`、既定 15 分）を求め、権限は操作ごとに組み込みのロールで判定する（4.11）。

運営者のセッションは公開のリスナーのホスト型のログイン画面で作られ、Cookie（`__Host-iam_session`）は公開のオリジンに付く。
管理のリスナーは別のオリジン（別のポート、多くは別のホスト名か社内網だけ）で、この Cookie を受け取れない。

決めることは、管理のリスナーの画面が、ブラウザにトークンを渡さずに、運営者としての資格をどう手に入れるかである。

最初の案は、公開のリスナーに独自の手渡しのエンドポイントを作り、1 回限りのコードで同じ系列のセッションを渡す形だった。守りは強いが、
OSS として、利用者が既に知っている標準の流れ（OIDC と OAuth）から外れた独自の仕組みを増やすのは避けたい。iam は OIDC Provider で、
認可コードフロー（0066）・Resource Indicators（0112）・DPoP（0113）・step-up（0093）を既に持つので、画面をその普通の
クライアントにする。

## 決定

### 形

- 運営者の画面は、管理のリスナーで動く **機密の OIDC クライアント**にする。ブラウザの側（imohiyoko-ui の静的な画面）はトークンを
  持たず、code の交換・トークンの保管・管理 API への中継は管理のリスナーのサーバーの側で行う（BFF。IETF の
  「OAuth 2.0 for Browser-Based Applications」の Backend For Frontend の形）
- 画面の OIDC クライアントは、iam の外のアプリと同じ標準の手順だけを使う：Discovery、`/oauth2/authorize`、`/oauth2/token`、
  `/oauth2/revoke`。iam の内部の関数を直接呼ばない。役割を分けた構成（0091）でも、管理のプロセスは公開の issuer に HTTPS で話す
  だけでよく、共有の EphemeralStore は要らない。実装は依存に既にある zitadel/oidc の `rp` を使う

### 流れ（すべて標準）

1. 運営者が管理のリスナーの `/console/` を開く。画面のセッションが無ければ、画面は `/console/auth/login?return_to=…` に送る
   （imohiyoko-ui の決まり。0144）
2. 管理のリスナーは `state`・`nonce`・PKCE の `code_verifier` を作り、管理のオリジンの `__Host-` の HttpOnly・`SameSite=Lax` の
   Cookie に封をして置く（5 分）。公開のオリジンの `/oauth2/authorize` へ送る。要求は `response_type=code`、
   `code_challenge_method=S256`、`scope=openid`、`resource=<管理 API のリソース>`（RFC 8707）、`max_age=<max_auth_age>`、
   `dpop_jkt`（下の DPoP）。`par` が動いていれば PAR（RFC 9126）で送る
3. 運営者はいつものホスト型のログイン画面（passkey・TOTP・Org SSO を含む）でログインする。既にログインしていて `max_age` の内なら
   画面は出ない
4. iam は戻り先 `<admin_console_url>/console/auth/callback` に code を返す。管理のリスナーは `state` を確かめ、
   `client_secret`（か `private_key_jwt`）・`code_verifier`・`resource`・DPoP の証明を付けて token エンドポイントで交換し、
   ID トークン（`nonce`・`aud`）を確かめる
5. トークンは画面のセッション（管理のリスナーの EphemeralStore に、データ鍵で封をして置く。キーは Cookie の値のハッシュ）に置き、
   ブラウザには推測できない ID だけを `__Host-` の HttpOnly・`SameSite=Strict` の Cookie で渡す
6. 以後の `/console/api/…` は、画面のセッションのアクセストークンを DPoP の方式で付けて管理 API の経路に通す。期限が来れば
   リフレッシュトークンで更新する。CSRF はカスタムヘッダーと `SameSite=Strict` で防ぐ

### 組み込みのクライアントとリソース

- `admin_console` が動いていて、設定 `server.admin_console_url`（管理の画面の外から見た https のオリジン）があるとき、iam は
  次の 2 つを予約して持つ。どちらも管理 API からは作れず、変えられず、消せない（変えようとすると `403 reserved`）
  - クライアント `iam-admin-console`：機密・first_party（同意画面なし）。戻り先は `<admin_console_url>/console/auth/callback` の
    1 つだけ。秘密は設定 `server.admin_console_secret_env` の環境変数から読む（起動の後に消す）。`dpop_bound_access_tokens: true`
  - リソース `<admin_console_url>/v1/admin`（RFC 8707 の `resource` と `aud`）：要求できるのは `iam-admin-console` だけ。
    サービスアカウントからは要求できない
- 設定が無ければ、どちらも無く、管理 API は下のトークンを受けない（今までどおり）

### 管理 API に足すもの

`withAdminAuth` に、4 つ目の資格情報として「管理 API に向けた OIDC のアクセストークン」を足す。運営者の権限の入口が増えるので、
次の条件を **すべて** 満たすときだけ受ける。どれかが欠ければ未認証（今と同じ 401）。

- フィーチャー `admin_console` が動いていて、予約のクライアントとリソースがある
- トークンの検証（0066）を通る：認可の失効・期限に加え、**ログインの系列（`sid`）の今のセッション**を Validate と同じ規則で確かめる
- `aud` が予約のリソースと完全一致し、`client_id` が `iam-admin-console`。ほかのクライアントのトークン・別のリソースのトークン・
  UserInfo 用のトークンは受けない（audience の混同を防ぐ）
- DPoP に結び付いていて、同じ鍵の証明がある（0113 の `checkResourceBinding`。`htu` は `oidc.dpop.admin_url`）。Bearer の方式では受けない
- 主体がユーザーで、系列の今のセッションが制限の無いセッションである（2 要素目の確認待ちなどは通らない）

受けたトークンは、運営者のセッションと同じ `adminPrincipal`（種類 user）にする。違いは次のとおり。

- 認証の文脈（0084）は認可に保存した値から作る：`amr`・`acr`・`auth_time`・`sid`。セッションから作るものと同じ項目
- 権限は今までどおり操作ごとに組み込みのロールで判定する。トークンのスコープで権限を足したり絞ったりしない（スコープは `openid` だけ）

### 今の案の良い点を、標準の仕組みでどう保つか

| 守りたいこと | 保ち方 |
|---|---|
| ブラウザの JS にトークンを渡さない | BFF。トークンは管理のリスナーのサーバーの側だけに置き、ブラウザは HttpOnly の Cookie の ID だけを持つ |
| 盗んだトークンを他で使わせない | DPoP（RFC 9449）。鍵は管理のリスナーが持ち、画面のセッションごとに作る。`aud` を管理 API に限る（RFC 8707） |
| 盗んだ code・ログインの CSRF | PKCE（S256）と `state`、機密クライアントの認証。code は 1 回限りで 1 分（0066） |
| 操作ごとの権限の判定 | 変えない。トークンは「誰か」を示すだけで、権限は各操作が判定する |
| 直近の認証（`max_auth_age`） | 下の「直近の認証」 |
| 「自分ではない」・系列の失効で画面も切れる | トークンは系列に結び付く（0066）。系列が終われば、管理 API での検証が毎回失敗する。加えて画面は Back-Channel Logout を受ける |
| 画面のログアウトでブラウザは残す | トークンの失効（RFC 7009）で、画面の認可だけを失効させる。ブラウザのセッションは残る |

### 直近の認証

- 管理 API は、このトークンには認可の `auth_time` を `max_auth_age` と比べる（リフレッシュでは `auth_time` は進まない。0066）。
  過ぎていれば今と同じ `401 reauthentication_required` に、RFC 9470 の
  `WWW-Authenticate: DPoP error="insufficient_user_authentication", max_age="<秒>"` を足す（0093 の IAM 自身の API と同じ形）。
  ほかの要件（`aal_at_least`）を満たさないときは `acr_values` も付ける
- 画面はこれを受けたら、入力を残したまま別の窓で `max_age`（と `acr_values`）を付けて 2〜5 をやり直し、操作を送り直す。
  OIDC の `max_age` は「その時刻より後のログイン」を求めるので、ホスト型のログイン画面でログインし直すことになる

### 失効とログアウト

- 系列が終わったとき（ログアウト・「自分ではない」（0133）・運営者による失効・停止・認証情報の無効化など）、0066 の Back-Channel
  Logout で予約のクライアントにも Logout Token が積まれる。管理のリスナーは `<admin_console_url>/console/auth/backchannel-logout`
  で受け、同じ `sid` の画面のセッションを消す。届かなくても、トークンの検証が系列を見るので管理 API は通らない（Logout Token は
  片付けのため）
- 画面のログアウトは、`/oauth2/revoke` でリフレッシュトークンを失効させ（認可ごと失効する。0066）、画面のセッションを消す。
  ブラウザのセッション（公開のオリジン）は残す
- 監査ログは今の仕組みのまま：認可で `oidc.authorized`（client_id `iam-admin-console`）。管理 API の操作には系列（`sid`）を付ける（0136）

### 前提と制限

- 管理のプロセスから公開の issuer（`server.public_url`）へ HTTPS で届くこと。ブラウザは管理のオリジンと公開のオリジンの両方に届くこと
  （公開のオリジンでログインするため）
- `admin_console` は `server.admin_console_url` が無ければ警告だけで画面を出さない（OIDC Provider が `server.public_url` を
  待つのと同じ）。あれば、`server.public_url`・`server.admin_console_secret_env`（32 バイト以上の秘密）・`oidc.dpop.admin_url`・
  `dpop` と `resource_indicators` のフィーチャーを求め、足りなければ起動のときに設定の誤りにする
- 初めは既定の realm だけで動く（ほかの realm の運営者の画面は、必要になったら足す）
- `max_age` のために、ログイン済みでも 15 分ごとにログインし直すことになる（今の管理 API と同じ厳しさ）

## 結果

- 運営者の画面は、iam の上で動く普通の OIDC クライアントになる。流れは OIDC と OAuth の RFC だけで説明でき、同じ形のものを
  外のアプリとしても作れる
- 公開のリスナーに独自のエンドポイントを足さない。管理と公開で EphemeralStore を共有する必要も無い
- 管理 API には、管理 API に向けた OIDC のアクセストークンという入口が 1 つ増える。受けるのは予約のクライアント・予約のリソース・
  DPoP の 3 つが揃ったときだけで、権限の判定と系列による失効は運営者のセッションと同じ
- ブラウザのセッションと画面の認可は別に失効できる

### 標準で足りず、iam の独自になる部分

- 管理 API が OIDC のアクセストークンを運営者の資格として受けること自体は、iam の管理 API の約束である（Bearer / DPoP の受け方は
  RFC 6750・9449 のとおり）
- 予約のクライアントとリソースを設定から自動で持つこと（管理 API からは触れない）。標準には「OP が自分の管理画面をどう登録するか」の
  決まりが無いため
- `max_auth_age` を `auth_time` で比べ、RFC 9470 の形で返すこと。返し方は標準だが、15 分という規則は iam の 4.11 の決まり

## 検討した代替案

- 独自の手渡し（最初の案）：公開のリスナーで同じ系列のセッションを作り、1 回限りのコードで管理のリスナーに渡す。守りは同じくらい
  強いが、OIDC と同じ役割の仕組みを独自に作ることになり、利用者が読み解くものと公開のエンドポイントが増える。管理と公開で
  EphemeralStore の共有も要る
- 管理のリスナーにログイン画面を作り直す（公開のログイン API をヘッドレスで呼ぶ）：passkey のオリジン（Related Origin Requests）・
  外部 IdP の戻り先・ボット対策を管理のオリジンにも用意する必要がある
- 画面をブラウザだけの公開クライアント（SPA）にし、トークンを JS に持たせる：BFF より守りが弱く（XSS でトークンが漏れる）、
  運営者の権限には向かない
- 管理 API を Token Exchange（RFC 8693）で受ける：ブラウザのセッションのトークンを交換に出す必要があり、管理のオリジンからは
  取り出せない。認可コードフローで足りる
- 公開と管理を同じホスト名にし、Cookie をポートをまたいで共有する：管理のリスナーを別のホスト名や社内網に置く構成で使えず、
  公開のオリジンの XSS が管理の権限に直結する
