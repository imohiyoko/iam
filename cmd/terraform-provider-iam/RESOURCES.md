# リソース

<!-- go test -run TestGenerated -update で作る。手で直さない -->

使い方は [README.md](README.md)。「返る」は iam が決める項目。どのリソースにも `id` がある。

## iam_action_namespace

操作の名前空間に求める認証の強さとリスクの境界。消すと、何も求めない。

import の ID：`<name>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須・作り直し | 名前。 |
| `bands` | オブジェクトの表 |  | リスクの種類 → 段階の境界。省けば realm の境界 |
| `bands.high` | 整数 | 必須 | この点数以上が high |
| `bands.medium` | 整数 | 必須 | この点数以上が medium |
| `requirements` | JSONの表 |  | 操作 → 条件。省けば要件なし。JSON の文字列で書く（`jsonencode`）。 |

## iam_app_access

連携先を使える会社・Group・人の絞り込み。3 つとも空なら「だれも使えない」。消すと絞り込みをやめ、全員が使えるようになる。

import の ID：`<kind>/<app_id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `kind` | 文字列 | 必須・作り直し | 連携先の種類（`client`・`saml_sp`・`wsfed_rp`）。 |
| `app_id` | 文字列 | 必須・作り直し | 連携先の ID（`client` なら client_id）。 |
| `groups` | 文字列の配列 | 必須 | 使える Group の ID（Org のものも realm のものも） |
| `orgs` | 文字列の配列 | 必須 | 使える Org の ID |
| `users` | 文字列の配列 | 必須 | 使える人の ID |

## iam_attribute

カスタム属性の定義。`id` は `key` と同じ。型と暗号化を変えると作り直しになり、入っていた値は消える。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `claim` | 文字列 |  | 対応付ける OIDC の標準クレーム（フィーチャー standard_claims。ADR 0127）。profile のスコープの `name`・`family_name`・ `given_name`・`middle_name`・`nickname`・`preferred_username`・`profile`・`picture`・`website`・`gender`・`birthdate`・ `zoneinfo`・`locale`、phone の `phone_number`・`phone_number_verified`、address の `address.formatted`・ `address.street_address`・`address.locality`・`address.region`・`address.postal_code`・`address.country`。 `phone_number_verified` は boolean、ほかは string か enum。空なら対応付けない |
| `encrypted` | 真偽 | 作り直し |  |
| `in_token` | 真偽 |  |  |
| `key` | 文字列 | 必須・作り直し |  |
| `max_length` | 整数 |  |  |
| `type` | 文字列 | 必須・作り直し |  |
| `user_editable` | 真偽 |  |  |
| `values` | 文字列の配列 |  |  |

## iam_client

連携先（OIDC のクライアント）。`id` が client_id。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `backchannel_client_notification_endpoint` | 文字列 |  | ping の通知先（https。`backchannel_token_delivery_mode` が ping のときだけ、必須） |
| `backchannel_logout_uri` | 文字列 |  | Back-Channel Logout の送り先。公開でないアドレス（社内など）には、設定 `oidc.backchannel_logout.allow_private_networks` が true のときだけ送る（ADR 0161） |
| `backchannel_token_delivery_mode` | 文字列 |  | CIBA のトークンの受け取り方（OpenID CIBA Core 4。フィーチャー `ciba`。ADR 0114）。機密の連携先だけ。無ければ CIBA を 使えない。フィーチャーが動いていなければ付けられない（`invalid_client_metadata`）。CIBA だけの連携先は `redirect_uris` が空でよい |
| `device_authorization_grant` | 真偽 |  | Device Authorization Grant（RFC 8628）を許す。フィーチャー `device_flow` が動いているときだけ true にできる（ADR 0095） |
| `dpop_bound_access_tokens` | 真偽 |  | token エンドポイントで常に DPoP の証明を求める（RFC 9449 5.2。フィーチャー `dpop` が動いているときだけ true にできる） |
| `fapi2_security_profile` | 真偽 |  | FAPI 2.0 Security Profile を強いる（ADR 0117）。フィーチャー `fapi2`・`par` と、`dpop` か `mtls_client_auth` が動いているときだけ true にできる。true なら private_key_jwt か mTLS の認証、`dpop_bound_access_tokens` か `tls_client_certificate_bound_access_tokens`、 ES256 の ID トークン、https の戻り先が要り、Device Authorization Grant は使えない。PAR を求め、リフレッシュトークンは ローテーションしない。省けば false |
| `frontchannel_logout_session_required` | 真偽 |  | `frontchannel_logout_uri` に `iss` と `sid` を付けるか（既定 false） |
| `frontchannel_logout_uri` | 文字列 |  | Front-Channel Logout の送り先（OIDC Front-Channel Logout 1.0。フィーチャー `oidc_logout`。ADR 0094）。ログアウトの 完了画面で iframe で開く。scheme・ホスト・ポートは `redirect_uris` のどれかと同じであること。フィーチャーが 動いていなければ、今の値から変えられない（`invalid_client_metadata`） |
| `id_token_signed_response_alg` | 文字列 |  | ID トークンと Logout Token の署名。`RS256` はフィーチャー `rs256` が動いているときだけ選べる（ADR 0122） |
| `jwks` | JSON |  | `private_key_jwt` の公開鍵（JWKS）。JSON の文字列で書く（`jsonencode`）。 |
| `jwt_access_tokens` | 真偽 |  | アクセストークンを JWT（RFC 9068。`typ: at+jwt`、`id_token_signed_response_alg` と同じアルゴリズム）で出す。フィーチャー `jwt_access_tokens` が動いているときだけ true にできる（ADR 0123）。リソースサーバーは JWKS で署名を確かめられるが、失効・停止は 期限まで届かない（イントロスペクションは今までどおり即時）。省けば false（不透明なトークン）。Token Exchange で出す アクセストークンは、この設定にかかわらず不透明なトークン |
| `name` | 文字列 | 必須 |  |
| `offline_access` | 真偽 |  | `offline_access` のスコープを受け、ログインの系列から切り離した認可（リフレッシュトークン）を出す（OIDC Core 11。ADR 0126）。 フィーチャー `offline_access` が動いているときだけ true にできる。ログアウト・セッションの期限では失効せず、本人は `/v1/me/offline-access` で取り消せる。省けば false（`offline_access` を求めても、普通の認可にする） |
| `org_listing` | 真偽 |  | 本人のアクセストークンを添えて `POST /oauth2/orgs` を呼び、本人が今入れる Org の一覧（`id`・`kind`・`name`）を読める（ADR 0143）。 会社の名前とほかの所属先を連携先に見せることになるので、Org を選ぶ画面を持つ連携先だけに許す。フィーチャー `org` が 動いているときだけ true にできる。認証の無い連携先（`none`）は呼べない。省けば false |
| `pkce_optional` | 真偽 |  | PKCE の無い認可要求も受ける（ADR 0168）。PKCE に対応していない RP をつなぐときだけ true にする。機密の連携先だけで、 `fapi2_security_profile` とは一緒に使えない。送ってきた `code_challenge` は、true でも必ず確かめる（S256 だけ）。省けば false |
| `post_logout_redirect_uris` | 文字列の配列 |  |  |
| `redirect_uris` | 文字列の配列 | 必須 | 1 つ以上。`device_authorization_grant` を許すか `backchannel_token_delivery_mode` を登録した連携先だけは空でよい |
| `require_pushed_authorization_requests` | 真偽 |  | 認可要求を PAR（RFC 9126）で送らせる。フィーチャー `par` が動いているときだけ true にできる（ADR 0112）。省けば false |
| `tls_client_auth_san_dns` | 文字列 |  |  |
| `tls_client_auth_san_email` | 文字列 |  |  |
| `tls_client_auth_san_ip` | 文字列 |  |  |
| `tls_client_auth_san_uri` | 文字列 |  |  |
| `tls_client_auth_subject_dn` | 文字列 |  | 証明書の主体の DN（RFC 4514 の文字列。完全一致） |
| `tls_client_certificate_bound_access_tokens` | 真偽 |  | トークンをクライアント証明書に結び付ける（RFC 8705 3。フィーチャー `mtls_client_auth` が動いているときだけ true にできる） |
| `token_endpoint_auth_method` | 文字列 | 必須 | `tls_client_auth`・`self_signed_tls_client_auth` は OAuth の mTLS（RFC 8705。フィーチャー `mtls_client_auth`。ADR 0113）。 `tls_client_auth` は `tls_client_auth_*` のどれか1つで証明書を照合し、`self_signed_tls_client_auth` は `jwks` の鍵と証明書の鍵を照合する |
| `client_secret` | 文字列 | 返る | client_secret。作ったとき（か、認証の方法を client_secret に変えたとき）にだけ返るので、取り込んだものでは空。 |

## iam_client_token_exchange

連携先に許す Token Exchange。消すと、何も許さない。

import の ID：`<client_id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `client_id` | 文字列 | 必須・作り直し | 連携先の client_id。 |
| `audiences` | 文字列の配列 | 必須 | 交換で発行するトークンの aud に選べるもの（連携先の client_id か資源の URI） |
| `impersonation` | 真偽 |  | 運営者のなりすまし（`requested_subject` と、承認済みの依頼の `impersonation_request`。ADR 0099、0135）を許す（フィーチャー `impersonation`） |
| `impersonation_window_default` | 整数 |  | この連携先の依頼の、代理できる時間の既定（秒。省略で realm の設定。ADR 0135）。`impersonation` が要る |
| `impersonation_window_max` | 整数 |  | この連携先の依頼の、代理できる時間の上限（秒。realm の上限を超えない。ADR 0135）。`impersonation` が要る |
| `subject_clients` | 文字列の配列 |  | この連携先自身のほかに、subject_token の aud として受け付ける連携先の client_id |

## iam_connection

外部の IdP（OIDC・OAuth）への接続。SAML と LDAP の接続は扱えない。iam は `client_secret` と `preset` を返さないので、画面で変えられても差分に出ない。この接続でログインしている人がいると消せない。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `client_id` | 文字列 | 必須 |  |
| `client_secret` | 文字列 | 必須 |  |
| `preset` | 文字列 | 必須・作り直し |  |
| `redirect_uris` | 文字列の配列 | 必須 |  |
| `slug` | 文字列 | 必須・作り直し |  |

## iam_event_subscription

イベントの Webhook の購読。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `enabled` | 真偽 |  |  |
| `event_types` | 文字列の配列 |  |  |
| `pii` | 文字列 |  |  |
| `url` | 文字列 | 必須 |  |
| `secret` | 文字列 | 返る | 署名の鍵。作ったときにだけ返るので、取り込んだものでは空。 |

## iam_group

realm の Group。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須 |  |

## iam_group_member

Group に直接入っている人・サービスアカウント・Group。変えると作り直す。

import の ID：`<group_id>/<principal_type>/<principal_id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `group_id` | 文字列 | 必須・作り直し | Group の ID。 |
| `principal_id` | 文字列 | 必須・作り直し |  |
| `principal_type` | 文字列 | 必須・作り直し | user・service_account・group（nested_groups が有効なとき） |
| `valid_from` | 文字列 | 作り直し | 所属の有効期間の始まり（ADR 0138）。省けば今から。group には付けられない。外すときは使わない |
| `valid_until` | 文字列 | 作り直し | 所属の有効期間の終わり。この時刻から効かず、所属は消える。省けば無期限。group には付けられない。外すときは使わない |

## iam_oauth_resource

iam のトークンを受ける自前の API（リソースサーバー）。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `clients` | 文字列の配列 |  | 認可コードフローで `resource` に指定してよい連携先の client_id |
| `introspection_clients` | 文字列の配列 |  | このリソースに向けたトークンをイントロスペクションしてよい連携先の client_id。空か省けばどの連携先でもよい（ADR 0120） |
| `name` | 文字列 | 必須 |  |
| `org_service_accounts` | 真偽 |  | Org に属するサービスアカウントなら、`service_accounts` に載せなくても `resource` に指定できるようにする（ADR 0141）。Org の管理者が自分で作った ものも含む。リソースサーバーは、イントロスペクションの `org_id` の範囲だけを許すこと |
| `scopes` | 文字列の配列 | 必須 |  |
| `service_accounts` | 文字列の配列 |  | client credentials で `resource` に指定してよいサービスアカウントの ID |
| `uri` | 文字列 | 必須 | `resource` の値（aud になる） |

## iam_org

会社（Org）。名前と持ち主は変えられず、変えると作り直しになる。消すと削除の予約になり、猶予の期間が過ぎると中身ごと消えるので、`lifecycle { prevent_destroy = true }` を付ける。`owner_id` は作るときだけ使い、後から変えても何もしない。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須・作り直し |  |
| `owner_id` | 文字列 | 必須 | 公開のユーザー ID |

## iam_org_domain

会社のドメイン。`txt_name`・`txt_value` を DNS に置いた後の確かめは、画面か管理 API（`:verify`）で行う。

import の ID：`<org_id>/<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `org_id` | 文字列 | 必須・作り直し | 会社（Org）の ID。 |
| `domain` | 文字列 | 必須・作り直し |  |
| `status` | 文字列 | 返る | 確かめの状態。 |
| `txt_name` | 文字列 | 返る | 所有の証明に置く TXT レコードの名前。 |
| `txt_value` | 文字列 | 返る | TXT レコードの値。 |

## iam_org_settings

会社の設定（セッションの寿命、ログインポリシーなど）。消すと、すべて既定に戻る。iam は、全員が SSO で入れると分かると `require_sso` を自動でオンにするので、`login_policy` を書くなら `require_sso` も書く。

import の ID：`<org_id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `org_id` | 文字列 | 必須・作り直し | 会社（Org）の ID。 |
| `absolute_lifetime_seconds` | 整数 |  | 認証の時刻からのセッションの寿命 |
| `idle_timeout_seconds` | 整数 |  |  |
| `login_policy` | オブジェクト |  | Org のログインポリシー（フィーチャー org_login_policy）。ログインと Org の切り替えで判定し、満たさなければその Org に入れない （理由は policy.<種類>）。空の項目は判定しない。`require_passkey`・`min_aal`・`deny_restricted_authenticators` は使っている間も 確かめ、足りないセッションと発行済みのトークンではその Org を使えない（ADR 0165） |
| `login_policy.deny_restricted_authenticators` | 真偽 |  | amr に SP 800-63B の制限付きの認証器（SMS・音声の OTP。sms・tel）があるセッションを入れない（理由は policy.restricted_authenticator。ADR 0104） |
| `login_policy.ip_allowlist` | 文字列の配列 |  | 要求の IP がこのどれか（CIDR）に入ること |
| `login_policy.membership_email_domains` | 文字列の配列 |  | Membership に結び付けたメール（無ければ primary、確認済み）のドメインがこのどれかであること |
| `login_policy.min_aal` | 整数 |  | amr から求めた AAL（SP 800-63B）がこの値以上のセッションだけを入れる（理由は policy.min_aal）。フィーチャー acr も要る（ADR 0093） |
| `login_policy.passkey` | オブジェクト |  | Org の段の認証器のポリシー（ADR 0096）。認証に使った passkey が realm の段に加えてこれも満たすこと（理由は policy.passkey_authenticator）。passkey を使わない認証には効かない。フィーチャー passkey_attestation も要る |
| `login_policy.passkey.allowed_aaguids` | 文字列の配列 |  | 許可する認証器の AAGUID。空でなければ、このどれかであること |
| `login_policy.passkey.denied_aaguids` | 文字列の配列 |  | 拒否する認証器の AAGUID |
| `login_policy.passkey.min_certification_level` | 文字列 |  | 求める FIDO の認定レベル（FIDO Metadata Service の status report） |
| `login_policy.passkey.require_attestation` | 真偽 |  | 登録のときに信頼の起点（MDS か設定）に連なる attestation を確かめた passkey だけを通す。既存の passkey は確かめていない |
| `login_policy.require_passkey` | 真偽 |  | passkey で本人確認したセッションだけを入れる |
| `login_policy.require_sso` | 真偽 |  | この Org の connection（Org 専用 SSO。ADR 0077）で認証したセッションだけを入れる。フィーチャー org_managed_users も要る |
| `max_auth_age_seconds` | 整数 |  | 重要な操作に求める直近の認証の期限 |
| `requirements` | JSONの表 |  | Org の要件（ADR 0084）。操作（ワイルドカード `shop.payment:*` 可）→ 条件（付与の条件と同じ言語）。最大 64 件。 この Org を文脈にした判定で、どの付与で許されたかに関係なく求め、`attested` を暗黙に AND する（厳しくする方向だけ）。 Org 階層がオンなら祖先の Org の要件も AND する。操作が外れれば invalid_requirement、条件が外れれば invalid_condition。JSON の文字列で書く（`jsonencode`）。 |
| `warnings` | 文字列の表 |  | 警告のコードごとのアクション |

## iam_permission_catalog

連携先の権限のカタログ。`id` は `prefix` と同じ。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `display_name` | 文字列 | 必須 |  |
| `permissions` | オブジェクトの配列 | 必須 |  |
| `permissions.description` | 文字列 |  |  |
| `permissions.name` | 文字列 | 必須 | `<接頭辞>.<リソース>:<操作>` |
| `prefix` | 文字列 | 必須・作り直し |  |

## iam_personal_access_token_policy

Personal Access Token のポリシー。消すと、realm では何も決めない。

import の ID：`personal_access_token_policy`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `allowed_scopes` | 文字列の配列 | 必須 | 作れるスコープ（権限の名前。`x:*` も可）。空なら形だけを確かめる |
| `max_lifetime_seconds` | 整数 | 必須 | realm の寿命の上限（0 なら realm では決めない） |
| `require_expiry` | 真偽 | 必須 | 期限の無いトークンを作れない・使えない |

## iam_realm

realm（既定の realm の管理 API でだけ扱える）。省いた項目は今のまま変えない。既定の realm は設定ファイルで変える。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `hosts` | 文字列の配列 |  | この realm を指すホスト名（ポートなし）。最初のものが issuer と passkey の RP になる。既定の realm のホスト（`server.public_url`・運営者の画面）は付けられない（`400 invalid_hosts`） |
| `settings` | オブジェクト |  | realm ごとの設定（ADR 0083）。省いた項目は設定ファイルの `realm` の値 |
| `settings.declared_context_clients` | 文字列の配列 |  | 判定（authz:check）で認証の文脈を申告できるサービスアカウントの ID（ADR 0084）。申告は attested でない |
| `settings.disabled_methods` | 文字列の配列 |  | この realm で止める認証方式のプラグインの名前（`sms` など。ADR 0104）。止めた方式はこの realm で 404 になる。 登録済みの認証情報は残る |
| `settings.email_storage` | 文字列 |  |  |
| `settings.fapi2_security_profile` | 真偽 |  | この realm のすべての連携先に FAPI 2.0 Security Profile を強いる（フィーチャー `fapi2`。ADR 0117）。条件を満たさない連携先は 登録できず、既にあるものは認証できなくなる。Discovery は強いるものだけを出す |
| `settings.org_creation` | 文字列 |  |  |
| `settings.org_deletion_grace_seconds` | 整数 |  |  |
| `settings.passkey_policy` | オブジェクト |  | realm の段の認証器のポリシー（フィーチャー passkey_attestation。ADR 0096）。空のオブジェクトで外す |
| `settings.passkey_policy.allowed_aaguids` | 文字列の配列 |  | 許可する認証器の AAGUID。空でなければ、このどれかであること |
| `settings.passkey_policy.denied_aaguids` | 文字列の配列 |  | 拒否する認証器の AAGUID |
| `settings.passkey_policy.min_certification_level` | 文字列 |  | 求める FIDO の認定レベル（FIDO Metadata Service の status report） |
| `settings.passkey_policy.require_attestation` | 真偽 |  | 登録のときに信頼の起点（MDS か設定）に連なる attestation を確かめた passkey だけを通す。既存の passkey は確かめていない |
| `settings.quota_count` | オブジェクト |  |  |
| `settings.quota_count.future` | 真偽 |  |  |
| `settings.quota_count.invited` | 真偽 |  |  |
| `settings.quota_count.suspended` | 真偽 |  |  |
| `settings.require_pushed_authorization_requests` | 真偽 |  | この realm のすべての連携先に PAR（RFC 9126）を求める（フィーチャー `par`。ADR 0112） |
| `settings.timezone` | 文字列 |  |  |
| `settings.user_deletion_grace_seconds` | 整数 |  |  |
| `settings.verified_via` | 文字列の配列 |  |  |
| `slug` | 文字列 | 必須・作り直し | 英小文字・数字・ハイフン（63 文字まで） |
| `issuer` | 文字列 | 返る | issuer の URL。 |

## iam_risk_type

リスクの種類。省いた `band` は今のまま変えない。

import の ID：`<name>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須・作り直し | 名前。 |
| `band` | オブジェクト |  |  |
| `band.high` | 整数 | 必須 | この点数以上が high |
| `band.medium` | 整数 | 必須 | この点数以上が medium |
| `enabled` | 真偽 | 必須 |  |

## iam_role

独自のロール。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須 |  |
| `permissions` | 文字列の配列 | 必須 |  |

## iam_role_binding

ロールの付与。変更の口が無いので、変えると作り直す。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `condition` | JSON | 作り直し | 付与の条件（ADR 0084）。条件を満たすときだけ付与が効く。型付きの木で、各節はちょうど1つの項目を持つ： `all`・`any`（子の配列）、`amr_has`（手段の配列。いずれかを使った）、`factors_at_least`（1〜3）、 `auth_within`（認証からの秒。1〜86400）、`risk_below`（`{type, score}`。点数が未満。score は 1〜100）、 `risk_at_most`（`{type, level}`。level は low / medium / high）、`attested`（true。文脈を IAM が確かめた）、 `aal_at_least`（1〜3。amr から求めた AAL。フィーチャー acr が要る。ADR 0093）。 深さ 4・葉 16 まで。リスクの種類は realm の一覧で有効なものだけ。外れれば `400 invalid_condition`。JSON の文字列で書く（`jsonencode`）。 |
| `principal_id` | 文字列 | 必須・作り直し |  |
| `principal_type` | 文字列 | 必須・作り直し | user / group / service_account |
| `resource_id` | 文字列 | 作り直し |  |
| `resource_type` | 文字列 | 作り直し |  |
| `role` | 文字列 | 必須・作り直し |  |
| `valid_from` | 文字列 | 作り直し | 有効期間の始まり（ADR 0138）。省けば今から |
| `valid_until` | 文字列 | 作り直し | 有効期間の終わり。この時刻から効かず、付与は消える。省けば無期限。過去や valid_from 以前なら 400 invalid_validity |

## iam_saml_service_provider

iam を IdP として使う SAML の SP。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `acs` | オブジェクトの配列 | 必須 |  |
| `acs.binding` | 文字列 |  | バインディングの URN。ACS は `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST` だけ（省略時も同じ）。 SLO は HTTP-Redirect か HTTP-POST（必須） |
| `acs.default` | 真偽 |  | 既定の ACS（AuthnRequest が ACS を指さないときと IdP-initiated）。無ければ最初のもの |
| `acs.index` | 整数 |  | ACS の番号（AssertionConsumerServiceIndex。SLO では使わない） |
| `acs.url` | 文字列 | 必須 | https の絶対 URL（フラグメント・利用者情報なし） |
| `allow_idp_initiated` | 真偽 |  | IdP-initiated の SSO を許す（既定 false） |
| `assertion_lifetime` | 整数 |  | Assertion の有効期間（秒。既定 300） |
| `attributes` | オブジェクトの配列 |  |  |
| `attributes.friendly_name` | 文字列 |  |  |
| `attributes.name` | 文字列 | 必須 | 属性の名前（`name_format` が uri なら絶対 URI） |
| `attributes.name_format` | 文字列 |  | `urn:oasis:names:tc:SAML:2.0:attrname-format:uri`（既定）・`basic`・`unspecified` の URN |
| `attributes.source` | 文字列 | 必須 | `user_id`・`email`（確認済みのものだけ出す）・`org_id`・`amr`・`attribute:<キー>`（フィーチャー `custom_attributes`） |
| `encryption_certificate` | 文字列 |  | Assertion を暗号化する SP の証明書（PEM か base64 の DER。RSA 2048 bit 以上）。あれば必ず暗号化する（AES-128-GCM と RSA-OAEP） |
| `entity_id` | 文字列 | 必須 | SP の Entity ID（絶対 URI） |
| `name` | 文字列 | 必須 |  |
| `name_id_format` | 文字列 |  | NameID の形式の URN（persistent（既定）・emailAddress・unspecified・transient） |
| `name_id_source` | 文字列 |  | NameID の値の出どころ（`user_id`・`email`・`attribute:<キー>`）。既定は emailAddress なら `email`、ほかは `user_id`。transient では使わない。本人が書ける属性（`user_editable`）は使えない（`400`。後で書けるようにしたら、その SP には `InvalidNameIDPolicy` を返す）。書けないように戻した属性の既存の値は保証されないので、使う前に運営者が書き直す |
| `require_signed_requests` | 真偽 |  | 署名の無い AuthnRequest を受けない（既定 false。署名があればいつも確かめる） |
| `sign_assertion` | 真偽 |  | Assertion に署名する（既定 true） |
| `sign_response` | 真偽 |  | Response に署名する（既定 false。どちらかは true） |
| `signing_alg` | 文字列 |  | 署名のアルゴリズム。`ES256`（ECDSA-SHA256。登録の既定）か `RS256`（RSA-SHA256。フィーチャー `rs256` が動いているときだけ。ADR 0125）。更新で省けば今の値を保つ（フィーチャー `rs256` が止まっていれば `ES256`） |
| `signing_certificates` | 文字列の配列 |  | AuthnRequest・LogoutRequest の署名を確かめる SP の証明書（PEM か base64 の DER。RSA 2048 bit 以上か ECDSA。期限切れは受けない） |
| `slo` | オブジェクトの配列 |  | SingleLogoutService（LogoutResponse を返す先）。登録するには `signing_certificates` が要る（LogoutRequest はいつも署名を求める） |
| `slo.binding` | 文字列 |  | バインディングの URN。ACS は `urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST` だけ（省略時も同じ）。 SLO は HTTP-Redirect か HTTP-POST（必須） |
| `slo.default` | 真偽 |  | 既定の ACS（AuthnRequest が ACS を指さないときと IdP-initiated）。無ければ最初のもの |
| `slo.index` | 整数 |  | ACS の番号（AssertionConsumerServiceIndex。SLO では使わない） |
| `slo.url` | 文字列 | 必須 | https の絶対 URL（フラグメント・利用者情報なし） |

## iam_service_account

サービスアカウント。変更の口が無いので、変えると作り直す（ID と鍵も変わる）。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `name` | 文字列 | 必須・作り直し |  |
| `org_id` | 文字列 | 作り直し | 共有 Org の公開 ID |
| `valid_from` | 文字列 | 作り直し |  |
| `valid_until` | 文字列 | 作り直し |  |

## iam_service_account_credential

サービスアカウントの鍵。消すと無効になる。`secret` は state に入るので、state を暗号化する。CI には、鍵の要らない `iam_workload_identity_binding` を使う。

import の ID：`<service_account_id>/<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `service_account_id` | 文字列 | 必須・作り直し | サービスアカウントの ID。 |
| `alg` | 文字列 | 作り直し |  |
| `expires_at` | 文字列 | 作り直し |  |
| `public_key` | JSON | 作り直し | private_key_jwt の公開鍵（JWK）。JSON の文字列で書く（`jsonencode`）。 |
| `type` | 文字列 | 必須・作り直し |  |
| `secret` | 文字列 | 返る | 鍵。作ったときにだけ返るので、取り込んだものでは空。 |

## iam_workload_identity_binding

外部の発行者の JWT とサービスアカウントの結び付け。変えると作り直す。

import の ID：`<provider_id>/<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `provider_id` | 文字列 | 必須・作り直し | 外部の発行者（`iam_workload_identity_provider`）の ID。 |
| `conditions` | オブジェクトの配列 | 必須・作り直し |  |
| `conditions.claim` | 文字列 | 必須 | JSON Pointer（RFC 6901） |
| `conditions.equals` | 文字列 |  |  |
| `conditions.in` | 文字列の配列 |  |  |
| `conditions.prefix` | 文字列 |  |  |
| `service_account_id` | 文字列 | 必須・作り直し |  |

## iam_workload_identity_provider

サービスアカウントのトークンに替えられる JWT の発行者（GitHub Actions など）。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `algorithms` | 文字列の配列 |  |  |
| `audiences` | 文字列の配列 | 必須 |  |
| `disabled` | 真偽 |  |  |
| `issuer` | 文字列 | 必須 | JWT の `iss`（https。完全一致） |
| `jwks` | JSON |  | 固定の JWKS（公開鍵だけ。ネットワークに出ない。`jwks_uri` とは併せない）。JSON の文字列で書く（`jsonencode`）。 |
| `jwks_uri` | 文字列 |  | 鍵の URL（https。Discovery を飛ばす。`jwks` とは併せない） |
| `max_token_lifetime` | 整数 |  | 秒。既定 3600 |
| `name` | 文字列 | 必須 |  |

## iam_wsfed_relying_party

WS-Federation の RP。

import の ID：`<id>`

| 項目 | 型 | | 説明 |
|---|---|---|---|
| `claims` | オブジェクトの配列 |  | 省けば `email` を `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` に出す。空の配列ならクレームを出さない |
| `claims.source` | 文字列 | 必須 | `user_id`・`email`（確認済みのものだけ出す）・`org_id`・`amr`・`attribute:<キー>`（フィーチャー `custom_attributes`） |
| `claims.type` | 文字列 | 必須 | クレームの種類（絶対 URI）。SAML 1.1 では最後の `/` の後ろが AttributeName になる |
| `name` | 文字列 | 必須 |  |
| `realm` | 文字列 | 必須 | `wtrealm`（絶対 URI） |
| `reply_urls` | 文字列の配列 | 必須 |  |
| `signing_alg` | 文字列 |  | 署名のアルゴリズム。`ES256`（ECDSA-SHA256。登録の既定）か `RS256`（RSA-SHA256。フィーチャー `rs256` が動いているときだけ。ADR 0125）。更新で省けば今の値を保つ（フィーチャー `rs256` が止まっていれば `ES256`） |
| `token_lifetime` | 整数 |  | Assertion の有効期間（秒。既定 3600） |
| `token_type` | 文字列 |  | 既定は saml11 |
