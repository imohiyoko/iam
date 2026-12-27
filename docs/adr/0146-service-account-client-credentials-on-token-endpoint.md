# 0146. サービスアカウントの client credentials を公開の `/oauth2/token` でも受け、出すのは開いたリソースに向けたトークンだけにする

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 5.5・5.10・11.2、[0074](0074-service-accounts.md)、[0112](0112-par-and-resource-indicators.md)、
  [0113](0113-sender-constrained-tokens.md)、[0141](0141-org-service-accounts.md)、issue #248

## 背景

サービスアカウントのトークンの入口は管理 API の `POST /v1/admin/token` だけにある（ADR 0074・0112）。ADR 0141 で Org の管理者が
自分の Org のサービスアカウントを作れるようになり、顧客のシステムがトークンを取る先も管理 API になった。管理 API を内側の
ネットワークに置くホスト先では、顧客は client credentials を使えず、期限の長い API キーに頼ることになる（ADR 0141 の「結果」で
「公開の側の入口は別に決める」とした）。

公開の側に入口を置くとき、場所は 2 つ考えられる。

- 標準の token エンドポイント `/oauth2/token`
- 公開の側の専用の経路（例：`/oauth2/service-accounts/token`）

ADR 0112 は `/oauth2/token` を退けた。理由は「連携先（clients）とサービスアカウントの 2 つの主体が同じ入口に並び、client_id の
名前空間と認証方式の確かめを分ける必要が出る」ことだった。一方、IAM は OSS として、標準の OAuth クライアントやライブラリが
Discovery（RFC 8414）の `token_endpoint` と `grant_types_supported` を読んでそのまま使えることを大事にしたい。専用の経路は
どのメタデータにも載らず、利用者が場所を知っている必要がある（今の `/v1/admin/token` と同じ）。

今の main で次を確かめた。

- client_id の形は主体ごとにいつも違う。連携先は `cli_…`、サービスアカウントは `sva_…`（`shared/id`）で、利用者が選べない
- `/oauth2/token` には、zitadel/oidc の op.Server の前で受ける grant がすでに 3 つある（CIBA・Device Authorization Grant・
  OpenID4VCI の pre-authorized code）。どれも `grant_types_supported` に足している
- client credentials の確かめ（`client_secret`・ML-DSA を含む `private_key_jwt`）と発行は `authn/serviceaccount` にまとまっている
- `resource` の無い要求には管理 API 向けのトークンを出す（管理 API の入口ではそれが正しい）
- 管理 API の入口にはレートリミットが無い（内側に置く前提）

## 決定

### 入口とフィーチャー

- フィーチャー `public_client_credentials`（既定オフ。依存は `service_accounts` と `resource_indicators`）
- 動いているとき、`/oauth2/token`（複数 realm では `/realms/{slug}/oauth2/token`。realm は issuer で決まる）の
  `grant_type=client_credentials` のうち、client_id が `sva_` で始まるものを op.Server の前で受ける。client_id は
  `client_secret_basic` の利用者名、`client_secret_post` の `client_id`、`private_key_jwt` の `client_id`（無ければ assertion の `iss`）の順で読む
- それ以外（連携先の client_credentials、オフのとき）は今までどおり op.Server に渡す（連携先は `unauthorized_client`）
- `/v1/admin/token` は内側からの利用のため、今のまま残す

### 出すトークン

- `resource`（RFC 8707）は必須で、1 つだけ。無い・2 つ以上・登録されていない・このサービスアカウントに開かれていない
  （名前で載っていない、Org のサービスアカウントには `org_service_accounts` が false）なら `invalid_target`
- 出すのは今と同じ `sat_…` で、`audience` を持つものだけ。管理 API 向けのトークンは公開の側では出さない
  （`audience` のあるトークンは管理 API の Bearer で使えない。ADR 0112）
- スコープ・寿命・イントロスペクション・取り消しの効き方は ADR 0112 のまま

### 認証

- 方式は管理 API の入口と同じ（`client_secret_basic`・`client_secret_post`・`private_key_jwt`。ES256・EdDSA・ML-DSA-65）
- `private_key_jwt` の `aud` は issuer と token エンドポイントの URL のどちらも受ける（多くのライブラリは後者を入れる。PAR と CIBA と同じ）
- 存在しないサービスアカウント、削除・停止・有効期間外のもの、秘密や署名の誤りは、すべて同じ `invalid_client`（401）で返す。
  応答の時間の差は、ログインと同じく応答時間の下限（`security.login.min_response_time`）の内側に隠す

### DPoP（ADR 0113）

- 証明の `htu` は token エンドポイントの URL。結び付けたトークンの扱いは今と同じ

### 総当たりへの備え

- この入口に、接続元（IP。IPv6 は /64）ごとのレートリミットを置く。上限と窓はログインの `security.login.rate_limit.per_ip`・`window`
  を使い、数えるのはログインとは別にする（機械の要求がログインの枠を使い切らないため）。超えたら `429` と `Retry-After`。
  発動は今のレートリミットと同じく監査ログ（`rate_limit.triggered`）に窓ごとに 1 回残す
- client_id ごとには数えない。秘密は 256 ビットで総当たりは現実的でなく（`client_secret` は秘密のハッシュで引くため、client_id を
  当てても近づかない）、client_id は公開の値なので、client_id ごとに数えると第三者が顧客のシステムを締め出せる

### Discovery

- フィーチャーが動いているときだけ、`grant_types_supported` に `client_credentials` を足す
  （OIDC Discovery と `/.well-known/oauth-authorization-server` の両方）
- `token_endpoint_auth_methods_supported`・`token_endpoint_auth_signing_alg_values_supported` は今の値に含まれているので変えない

### ADR 0112 との関係

- ADR 0112 の「サービスアカウントの client credentials」の入口と「結果」の `grant_types_supported` の一文、
  「検討した代替案」の「client credentials を `/oauth2/token` で受ける」を、この ADR で置き換える（ADR 0112 の状態は「一部置き換え: 0146」）

## 結果

- 標準の OAuth クライアントは Discovery の `token_endpoint` だけで、サービスアカウントのトークンを取れる。専用の URL を覚える必要が無い
- 管理 API を外に出さないホスト先でも、Org のシステムは期限の長い API キーではなく、短命で `aud` の付いたトークンを使える
- 公開の側から取れるのは、運営者が開いたリソースに向けたトークンだけで、管理 API と IAM 自身には使えない
- `grant_types_supported` はサーバー全体の値なので、連携先から見ても `client_credentials` が載る。連携先が使えば今までどおり
  `unauthorized_client` になる（RFC 8414 の意味のとおり）
- token エンドポイントの前で受ける grant が 4 つになる。op.Server の外の処理が増える
- 入口が 2 つ（管理 API と公開の側）になる。どちらも `authn/serviceaccount` の同じ処理を通す

## 検討した代替案

- **公開の側に専用の経路を置く**：ADR 0112 の考えはそのまま守れ、op.Server の前の処理も増えない。しかし、どのメタデータにも
  載らない独自の URL になり、標準のライブラリは場所を手で書く必要がある。OSS として標準に寄せる方を採る
- **連携先（clients）に client credentials を足し、サービスアカウントを使わない**：連携先はロールの付与の対象ではなく、
  Org の管理者が作る仕組み（ADR 0141）とも合わない（ADR 0074 と同じ理由）
- **公開の側でも `resource` を省けば管理 API 向けのトークンを出す**：管理 API を内側に置く意味が無くなる
- **`grant_types_supported` には載せない**：標準のクライアントが Discovery で見つけられず、`/oauth2/token` に載せる利点が半分になる
