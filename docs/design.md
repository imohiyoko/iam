# IAM Design Doc

- Status: Draft / Last updated: 2026-10-25
- このドキュメントは「今どうなっているか」だけを書く。判断の理由は [ADR](adr/README.md)、フェーズごとのゴールは [roadmap.md](roadmap.md)

## 1. 目的

セルフホストできる認証・認可基盤。

- **最低限**：個人識別。1ユーザーに複数のメールアドレス・複数の OAuth を紐付ける
- **ゴール**：ユーザーと Group の多対多。ログインに使った手がかり（メール、passkey、IP など）で Org を選ぶ
- **最終形**：エンタープライズ向けの全部入り。範囲は [scope.md](scope.md) で定め、以前に外した SCIM・ReBAC・管理画面なども既定オフのフィーチャーとして含める（ADR 0089）

## 2. 基本方針

### 2.1 認証と認可の分離

| | 認証 (authn) | アカウント管理 (account) | 認可 (authz) |
|---|---|---|---|
| 問い | 本人か、どの Org の文脈か | 誰がいて、どういう状態か | 何ができるか |
| 概念 | 認証手段、Org、Membership（所属の有無）、Session | User、メール、カスタム属性、停止と理由の履歴、有効期間、削除 | Group、Role、Permission |

authn は Group を知らない。確かめるのは authn、アカウントの書き込みは account が行い、ホットパスはアカウントの状態を Storage から自分で読む（ADR 0129。移行が済むまでは account のコードは `authn/account`、表は `authn_` の接頭辞にある）。

### 2.2 リポジトリ構成

同一リポジトリで、モジュール境界を強制する（ADR 0001）。

```
iam/
├── authn/      # 認証手段、Org、Membership、Session（ポートを定義）
├── account/    # User、メール、属性、停止、有効期間、削除（ポートを定義。ADR 0129。移行までは authn/account）
├── authz/      # Group、Role、Permission、判定（ポートを定義）
├── entitlements/  # 課金のプラン、利用権、シートの割り当て（IAM の外の領域。ADR 0131）
├── shared/     # ID 型、エラー型、監査ログなど最小限
├── adapters/   # ポートの実装：storage/{sqlite,postgres,mysql} ephemeral/{memory,redis} notifier/{webhook,smtp,dev} keystore/{file,env,awskms,gcpkms,vault}
├── server/     # HTTP（authn/authz を組み立てるだけ）、設定ファイル
├── cmd/iam/    # 設定を読みアダプタを選んで起動
├── cmd/terraform-provider-iam/  # 設定をコードで管理するプロバイダ（ADR 0171）
├── api/        # OpenAPI の定義（公開 API・管理 API の契約の正）
├── sdk/        # 管理 API の Go の SDK（iam のほかのパッケージを import しない。ADR 0170）
├── internal/archtest/  # モジュール境界の違反の検出
└── spikes/     # 前提の検証（ADR 0040〜0043）
```

- Go モジュールは、本体（ルート）、DB の Storage アダプタごと（`adapters/storage/sqlite` など）、`cmd/iam`、`cmd/iam-cli`、`cmd/terraform-provider-iam`、`spikes` に分ける（ADR 0015）。開発時は `go.work` で束ねる
- テーブル名は `authn_`・`account_`（ADR 0129 の移行の後）・`authz_`・`entitlements_`（ADR 0131）・`shared_` の接頭辞でモジュールを分ける（スキーマを持つ DB ではスキーマで分けてもよい）

- authz が authn から受け取るのは principal の ID と Org の ID だけ。モジュール間の呼び出しは公開インターフェース経由のみ
- DB はスキーマ（または名前空間・テーブル接頭辞）で分け、モジュールをまたぐ JOIN・外部キーは禁止（ID でのみ参照）
- コアは `adapters/` を import しない

### 2.3 標準への準拠

OIDC、WebAuthn に準拠する。認可 API は `check(principal, action, resource, context)`（4.5）。暗号は 9章。

### 2.4 技術スタックと外部依存

| 領域 | 選定 |
|---|---|
| 言語 | Go 1.27 以上（`crypto/mldsa`） |
| HTTP | `net/http`。OpenAPI で定義し oapi-codegen で生成 |
| SQL / マイグレーション | sqlc / goose（Storage アダプタごと） |
| ID | 型付き接頭辞 + 128bit（`usr_`、`org_`、`ses_` …）。内部 ID（既定 UUIDv7）は DB の外に出さず、外に出すのは乱数の外部 ID だけ。採番の方式は設定で差し替える（ADR 0045） |
| ライブラリ | zitadel/oidc、lestrrat-go/jwx、go-webauthn（13.2） |

コアは具体的な製品に依存しない。外部とはポート（Go のインターフェース）でつなぎ、アダプタはホスト先が選ぶ。

| ポート | 役割 | 同梱アダプタ |
|---|---|---|
| Storage（唯一の必須） | 永続データ | SQLite / PostgreSQL / MySQL |
| EphemeralStore | 短命データ・キャッシュ・カウンタ | インメモリ / Redis |
| Notifier | 通知すべき出来事を外部に渡す | Webhook / SMTP（直接送る） / 開発用 |
| KeyStore | 鍵の保管 | ファイル / 環境変数 / KMS で包んだもの（AWS KMS、Google Cloud KMS、Vault の Transit。ADR 0155） |
| Clock | 現在時刻 | システム時計 / テスト用の偽の時計 |
| EventSink | 監査ログ等の外部出力（6.3） | 標準出力 / syslog / OTLP / Webhook |
| SMSSender | SMS・音声のコードの送信（フィーチャー `sms_otp`。ADR 0104） | Twilio / 開発用 |
| PushSender | 本人の端末へのプッシュ（フィーチャー `push_auth`。ADR 0104） | Webhook（運用者のプッシュの中継へ） / 開発用 |

アダプタは設定で選ぶほか、IAM を Go ライブラリとして import して自作のアダプタを渡せる。Webhook 系は他言語でも実装できる。

#### Storage

- 単一インスタンスなら SQLite（cgo 不要のドライバ）だけで動く。規模が大きくなったら PostgreSQL / MySQL へ移行する前提
- `iam storage export / import` でアダプタ間を移行できる（暗号化済みデータはそのまま移す）
- Repository はドメインの言葉で定義し、**中身は DB ごとに最適化してよい**（JSONB、RETURNING、ltree など。ADR 0004）
- コアが前提にするのは、トランザクション（Unit of Work）、一意性、ID・範囲での取得だけ
- トランザクションは 2 種類。書き込みを含む `Tx` は、全インスタンスで 1 つずつ進む（件数の上限と監査ログのチェーンを守る。ADR 0042、0067）。読むだけの `View` は順番を待たずに同時に進み、1 つの時点の確定した内容を読む。中で書き込めば失敗する（ADR 0166）
- DB 固有の追加機能（LISTEN/NOTIFY など）はオプションのポート。無ければ代替手段に切り替える
- スキーマ・マイグレーションはアダプタごと。振る舞いの一致は契約テスト（12章）で保証する

#### EphemeralStore

正（source of truth）にしない。置くのは、セッション・認可判定のキャッシュ、OAuth の state / PKCE、WebAuthn の challenge、レートリミットのカウンタ。複数インスタンスでは共有できるアダプタが必要（起動時に構成を検査する）。

#### Notifier

既定では、IAM は**メールの文面も URL も作らない**。出来事を ID で外部に渡し、文面・リンク・配送は外部が行う（ADR 0031）。SMTP のアダプタを選んだときだけ、IAM が文面を作って直接送る（下）。

```json
{ "notification_id": "ntf_…", "type": "magic_link", "realm_id": "rlm_…", "user_id": "usr_…",
  "org_id": "org_…", "locale": "ja", "expires_at": "…", "has_secret": true }
```

- `user_id` は未登録のアドレス宛てなら無し、`org_id` は関係する場合のみ、`locale` は任意。`suspended` には種別を添える
- 種類：`email_verification` `magic_link` `account_exists` `recovery` `new_device_login` `credential_added` `credential_revoked` `suspended` `suspicious_session` `membership_invited` `deletion_scheduled` など
- **秘密（トークン・コード）と宛先はペイロードに入れない**。外部の配信側が `POST /v1/admin/notifications/{id}:claim` で**1回だけ**取り出す（`notifications:claim` 権限を持つ**配信用のサービスアカウント**が必要。これはサービスアカウントのフィーチャー（11.2）のオン・オフにかかわらず使え、権限は `notifications:claim` に固定）
  - 返すのは `to`・`token`・`expires_at`。利用者が入力した宛先は EphemeralStore に一時保持して返す（9.6 の最小化モードでも可）
  - IAM はトークンのハッシュだけを持つ。リンク先のアプリが公開 API（`/v1/magic-links:verify` など）で検証する
- 送出は outbox 経由（少なくとも1回。`notification_id` で重複排除）。Webhook には署名を付ける。期限内に取り出されなければ監査ログに残す
- SMTP のアダプタ（ADR 0156）：秘密と宛先は IAM の中で取り出し、テンプレート（日本語・英語、差し替え可）で組み立てて運用者の送信サーバーに TLS で渡す。Webhook と claim は使わない。秘密は送り終えてから消し、一時的な失敗は送り直す。結果は監査ログ `notification.sent`・`notification.undeliverable` に残す
- 開発用アダプタ（開発ビルドのみ）：設定した URL の形式でリンクを組み立てて表示する

### 2.5 提供形態

セルフホスト型。ライセンスは Apache-2.0。単一バイナリ + コンテナイメージ + Go ライブラリ。

- **ログインは2本立て**：ホスト型ログイン画面（OIDC）と公開 API（ヘッドレス）。画面も公開 API の上に作る（メールのコード、パスワード、passkey、外部 IdP、2要素目）。画面は作り込まない（テンプレート差し替えと多言語化のみ）。本人と運営者の画面は共通の部品 imohiyoko-ui で作り、ビルドして埋め込む（ADR 0144）。本人の画面 `/account/` では、passkey・認証アプリ・パスワード・メールアドレス・リカバリーコードを変えられる（ADR 0162）。ログインの途中の2要素目の登録と復旧の続きも、ここで行う（ADR 0163）
- **公開 API**：`/v1` でバージョニング。OpenAPI で定義し SDK も生成。管理 API とはパス・ポートを分ける。CSRF・CORS・レートリミットに対応
- **管理 API**：運営者・管理者のセッション（強い認証、4.11）か、サービスアカウントのクライアント認証（client credentials）で保護する
- **別ドメインでの passkey**：RP ID を設定可能にし、Related Origin Requests（`/.well-known/webauthn`）に対応。主要ブラウザは対応済み（Chrome/Edge 128+、Safari 18+、Firefox 152+）。関連付けられるドメインは実質5種類まで
- **OAuth を API で行う場合**：プロバイダからの戻り先をアプリ側に向けられる（許可リスト）
- **運用**：必須の外部依存なし。危険な構成は起動時に警告・拒否。マイグレーションは前進のみ（自動適用か明示コマンドかを選べる）。最初の運営者は CLI で作る

### 2.6 拡張性と機能の取捨選択

- 機能はフィーチャー単位で、ビルド時（11.11）と起動時の2段階でオン・オフする
- オフの機能はコストゼロ。処理経路は起動時に組み立て、リクエストごとに分岐しない
- データモデルは最初から全機能に対応した形にし、オフでも既定値が入るだけ
- フィーチャーごとにレイテンシを計測し、遅いものは捨てられるようにする
- ホットパス（トークン検証・認可判定）に同期の外部呼び出しを置かない（どうしても必要ならオプトインのフィーチャーにし、タイムアウトを必須にする）

### 2.7 時刻

- 保存と API の値はすべて UTC（RFC 3339）。表示の変換はホスト先・クライアントが行う
- realm の既定タイムゾーン（既定 UTC）を初期設定で決め、Org で上書きできる。使うのは**日付だけの入力**の変換時のみ（その日の0時として、その日付時点のオフセットで変換し、使ったタイムゾーンを記録）
- 時刻の取得は Clock ポートに統一。DB との時刻のずれを監視する（既定 1秒で警告）

### 2.8 セキュリティ設定の階層

どこまで厳しくするかはホスト先と Org が決める（ADR 0033）。

```
ホスト先（設定ファイル）：既定値と、realm・Org が設定できる範囲。項目ごとに Org が緩められるか
  └ realm：範囲内で上書き
      └ Org：範囲内で上書き（既定は厳しくする方向のみ）
```

- 効く値は、そのリクエストの realm と active な Org で決まる（個人 Org は realm に従う）
- 対象：警告のアクション（10章）、セッションの寿命（5.4）、使える認証手段と登録方法、パスワードの要件、2段階認証の要否、bot 対策（`pre_registration` フックを求めるか）、リカバリーコードの発行、復旧の経路と待機期間（4.12）、ログインポリシー（4.4）、認証器のポリシー（9.4）
- リスクの種類の一覧と段階の境界（ADR 0084）は realm の段に置く（管理 API `/v1/admin/risk-types`、権限 `risk_types:manage`）。点数は評価器（フック `post_authentication` と、`risk:write` を持つサービスアカウントだけが呼べる `/v1/admin/sessions/{id}:risk`・`/v1/admin/users/{id}:risk`）がセッションに入れる
- 設定の変更は監査ログに残す
- 13.5 の不変条件は設定で外せない
- 起動時に決まるもの（アダプタ、フィーチャー、サーバーの既定値）は設定ファイル、実行中に変わるもの（realm、IdP 接続、Org のポリシー、属性定義）は Storage に置き管理 API で変更する

## 3. ドメインモデル

- すべてのデータは realm に属する。`realm_id` を直接持つか、`realm_id` を持つ親（user、org、group など）を通じて属する。一意制約は realm 内で効かせる（親を通じて属する表は、親の ID を含めて一意にする）
- 認可の主体は principal（user / service_account / group）
- 個人情報の列は暗号化して保存する（9.5）

### 3.1 認証側 (authn)

```
realms               id, slug UNIQUE, settings（タイムゾーン、寿命、メールの保持モードなど）

users                id, realm_id
                     owner_org_id          NULL=個人ユーザー / 値=Org 管理ユーザー（11.3）
                     display_name          任意。既定では持たない（9.6）
                     status                active / deleted / merged（停止は suspensions）
                     merged_into           統合先（11.6）
                     valid_from, valid_until（4.8）
                     deletion_scheduled_at, legal_hold（4.10）
                     created_at, updated_at

user_data_keys       user_id PK, wrapped_key, key_id, created_at
                     ユーザーごとのデータ鍵。削除で個人情報が復号不能になる（9.5）

user_emails          id, realm_id, user_id
                     email_ciphertext, email_index（HMAC）, domain_index, key_id
                     verified_at, verified_via（code / oauth_provider / sso / invitation / admin）
                     is_primary, created_at
                     UNIQUE (realm_id, email_index)

user_identities      id, realm_id, user_id, connection_id, provider_subject
                     email_at_link（既定では持たない）, created_at, revoked_*
                     UNIQUE (connection_id, provider_subject)

connections          id, realm_id, owner_org_id（NULL=realm 共通 / 値=Org 専用 SSO）, type（oauth2 / oidc / saml / ldap）, config

recovery_codes       user_id, code_hash（argon2id）, used_at, created_at
authn_credentials    id, realm_id, user_id, method, lookup（検索キーのブラインドインデックス。任意）, lookup_key_id（ADR 0103）
                     data（方式固有のデータ。ユーザーのデータ鍵で暗号化）, data_version, created_at, last_used_at, revoked_*
                     UNIQUE (realm_id, method, lookup)（無効化していないもの）。認証方式のプラグインの汎用の認証情報（ADR 0090、0092）。
                     TOTP（method totp）とパスワード（method password）もここに置く（ADR 0101。方式専用の表は持たない）
                     passkey（method passkey）もここに置く。preferred_org_id（4.4）, reserve_lookup（ADR 0106）
authn_retired_credential_lookups  realm_id, method, lookup, lookup_key_id, retired_at, PK (realm_id, method, lookup)
                     無効化した認証情報の検索キー（reserve_lookup のもの。passkey の credential_id）。再登録を拒む。消去でも残す（ADR 0106）

service_accounts     id, realm_id, org_id, name, valid_from, valid_until, created_at
service_account_credentials  id, service_account_id, type（client_secret / private_key_jwt / api_key）
                     secret_hash or public_key, expires_at, revoked_*
service_account_tokens  id, service_account_id, credential_id, hash, audience, scopes, expires_at
                     audience が空なら管理 API 向け、あれば自前の API 向け（5.10、ADR 0112）

orgs                 id, realm_id, kind（personal / shared）, personal_owner_id, parent_org_id（11.4）
                     slug, name, valid_from, valid_until, timezone（NULL=realm の既定）, session_settings, created_at
                     UNIQUE (realm_id, slug)
memberships          id, user_id, org_id, status（invited / active / ended）
                     org_role（owner / admin / member）, email_id（この Org で使うメール。4.4）
                     valid_from, valid_until, ended_reason（left / removed / expired / org_deleted / user_deleted）
                     created_at, UNIQUE (user_id, org_id)
invitations          id, realm_id, org_id, email_index, email_ciphertext, org_role
                     valid_from, valid_until, invited_by, expires_at, status（pending / accepted / revoked / expired）, created_at
org_domains          org_id, domain, token, verified_at, checked_at（11.3、ADR 0075）
org_login_policies   （orgs.settings の login_policy に含める。ADR 0069）type（require_passkey / ip_allowlist / membership_email_domain / require_sso / passkey（ADR 0096）…）, config
org_quota_grants     id, realm_id, org_id, quota_key, kind（base / addon / override）, quantity
                     starts_at, ends_at（NULL=無期限）, source（manual / external）, external_ref, created_by, created_at
                     UNIQUE (org_id, quota_key, external_ref)

sessions             id, realm_id, principal_type（user / service_account）, principal_id
                     active_org_id         Org オンなら常に値あり / オフなら常に NULL
                     auth_methods（amr）, auth_credential_ids, warnings
                     ip, user_agent, created_at, last_seen_at, expires_at, revoked_at
suspensions          id, realm_id, target_type（user / org / service_account / membership）, target_id
                     category（tos_violation / customer_request / security_risk / billing …）
                     reason（内部向け）, external_ref, starts_at, ends_at（NULL=無期限）
                     created_by, created_at, lifted_at, lifted_by
clients              id, realm_id, name, trust_level（first_party / third_party。当面は first_party のみ）, redirect_uris
                     auth_method（private_key_jwt / client_secret / none）, id_token_signed_response_alg（ML-DSA-65 / ES256）, created_at
wsfed_relying_parties  id, realm_id, realm（wtrealm）, name, reply_urls, token_type（saml11 / saml20）, claims, token_lifetime
                     UNIQUE (realm_id, realm)。WS-Federation の RP（5.8、ADR 0110）
wsfed_certificates   realm_id, key_id（signing_keys の ID）, der, PK (realm_id, key_id)。署名鍵の自己署名の証明書
saml_service_providers  id, realm_id, entity_id, name, config（ACS・SLO・証明書・NameID・属性・署名と暗号化。JSON）
                     UNIQUE (realm_id, entity_id)。SAML の SP（5.9、ADR 0115）
saml_idp_certificates  realm_id, key_id, der, PK (realm_id, key_id)。SAML の IdP の署名鍵の自己署名の証明書
app_access           realm_id, kind（client / saml_sp / wsfed_rp）, app_id, created_at, updated_at, PK (realm_id, kind, app_id)。行があれば絞る（5.5.1、ADR 0149）
app_access_subjects  realm_id, kind, app_id, subject_type（org / group / user）, subject_id, PK (realm_id, kind, app_id, subject_type, subject_id)
oauth_resources      id, realm_id, uri（resource の値で aud になる）, name, scopes, clients, service_accounts
                     UNIQUE (realm_id, uri)。自前の API（RFC 8707。5.10、ADR 0112）
workload_identity_providers  id, realm_id, issuer, name, config（aud・鍵・alg・寿命の上限。JSON）, disabled
                     UNIQUE (realm_id, issuer)。Workload Identity Federation の発行者（5.13、ADR 0116）
workload_identity_bindings  id, realm_id, provider_id, service_account_id, conditions（JSON）。発行者の結び付け
vci_credential_configurations  id, realm_id, configuration_id, scope, config（形式・vct・表示・クレームの対応・有効期間。JSON）
                     UNIQUE (realm_id, configuration_id)、scope は realm で一意。OpenID4VCI の資格情報の定義（5.14、ADR 0119）
vci_issued_credentials  id, realm_id, user_id, configuration_id, status_index, holder_jkt, issued_at, expires_at, revoked_at
                     UNIQUE (realm_id, status_index)。発行した資格情報の記録（クレームの値は持たない）
ssf_streams          id, realm_id, service_account_id, delivery_method（push / poll）, endpoint_url, authorization_ciphertext, events_requested
                     events_delivered, status, cursor_seq, next_attempt_at, failures。SSF の送信側のストリーム（5.15、ADR 0118）
ssf_stream_subjects  stream_id, realm_id, subject（ユーザーの公開 ID）, PK (stream_id, subject)
ssf_poll_events      stream_id, realm_id, jti, seq, set_jwt, PK (stream_id, jti)。poll の待ちの SET
ssf_transmitters     id, realm_id, name, issuer, config（JWKS・aud・許す動作）, push_token_hash, enabled, UNIQUE (realm_id, issuer)
device_postures      realm_id, user_id, device_id, status, source, event_at, PK (realm_id, user_id, device_id)。端末の準拠状態

terms_versions       id, realm_id, document, version, title, url, sha256, effective_at, created_by, created_at, retired_at
                     UNIQUE (realm_id, document, version)。規約の版（9.6.1、ADR 0158）
terms_acceptances    realm_id, user_id, version_id, accepted_at, PK (realm_id, user_id, version_id)

user_attributes      user_id, key, value, PK (user_id, key)（11.7 の汎用形。アダプタが別の持ち方を選んでもよい）

scheduled_events     id, fire_at, event_type, payload, fired_at（4.8）
installed_features   feature, state（enabling / active / disabling）, data_version, updated_at（11.12）
```

`revoked_*` は `revoked_at, revoked_by, revoke_reason`。

### 3.2 認可側 (authz)

```
groups         id, realm_id, org_id（NULL=realm 全体）, name, UNIQUE (realm_id, org_id, name)（org_id が NULL の場合も一意になるよう、アダプタが DB に応じて実現する）
group_members  group_id, member_type（user / service_account / group）, member_id, valid_from, valid_until, PK (group_id, member_type, member_id)
authn_directory_groups  realm_id, connection_id, external_key（ディレクトリのグループの DN）, group_id, created_at
               PK (realm_id, connection_id, external_key), UNIQUE (realm_id, group_id)。LDAP の同期が作った Group（ADR 0102）
roles          id, realm_id, org_id（NULL=realm 共通）, name
role_permissions  role_id, permission（IAM 自身の "users:read" か、連携先の "docs.doc:read" など）
authz_permission_catalogs  realm_id, prefix, display_name, permissions（JSON）。連携先の権限のカタログ（ADR 0121）
role_bindings  role_id, principal_type, principal_id
               org_id（NULL=realm 全体）, resource_type, resource_id（NULL=Org 全体）, valid_from, valid_until
```

Group に入れるのは、その Org の active な Membership を持つユーザーか、その Org のサービスアカウントのみ（authz は authn の公開 API で確認する）。

本人は自分が所属する Org の Group を権限なしで読める（`GET /v1/me/orgs/{id}/my-groups`）。所属の参照だけの権限 `org:groups.read` は、Group に限って付与すると（`resource_type: group`）その Group の所属だけを読める（ADR 0085）。

## 4. 主要フロー

### 4.1 登録とログイン

ログインの識別子はメールアドレス、passkey、OAuth / SSO の外部 ID。**ユーザー名は持たない**（ADR 0037）。

| 要素 | 外部への送信 | 位置づけ |
|---|---|---|
| passkey | 不要 | 1要素目・2要素目。最も推奨。認証方式のプラグインのコアの方式（`passkey`。RP を決められれば動く。ADR 0106） |
| TOTP | 不要 | 2要素目。認証方式のプラグインのコアの方式（`totp`。フィーチャーに属さず、いつも動く。ADR 0101） |
| HOTP（RFC 4226） | 不要 | 2要素目。フィーチャー（`hotp`。認証方式のプラグイン。ADR 0092） |
| X.509 のクライアント証明書・スマートカード（PIV、CAC） | OCSP・CRL の取得 | 1要素目・2要素目。フィーチャー（`x509`。ADR 0103）。証明書は mTLS の専用の待ち受けか、設定で信じたプロキシのヘッダーで受ける |
| Verifiable Credentials（OpenID4VP 1.0、SD-JWT VC） | 不要（発行者の鍵は設定） | 1要素目・2要素目。フィーチャー（`openid4vp`。ADR 0108）。ウォレットの応答は方式のエンドポイント（direct_post）で受け、本人が登録した結び付けで引く |
| OAuth / SSO | 不要 | 識別は `(connection, provider_subject)` |
| メールのコード・マジックリンク | 必要（Notifier） | 所有確認、パスワードなしのログイン、復旧 |
| メール + パスワード | 不要 | フィーチャー（`password`。認証方式のプラグインの方式 `password`。ADR 0101）。他の認証基盤のハッシュも取り込める（11.21、ADR 0154） |
| SMS・音声の OTP | 必要（SMSSender。番号とコードを事業者に渡す） | 2要素目。フィーチャー（`sms_otp`。ADR 0104）。SP 800-63B の制限付きの認証器 |
| プッシュの承認（番号の照合付き） | 必要（PushSender。端末の宛先を中継に渡す） | 2要素目。フィーチャー（`push_auth`。ADR 0104） |
| Kerberos / SPNEGO（HTTP の Negotiate） | 不要（keytab で確かめる。`ldap` の結び付けではディレクトリを引く） | 1要素目。フィーチャー（`kerberos`。ADR 0107）。`Authorization: Negotiate` は汎用のログインの完了と登録のパスでだけ読む。プリンシパルは本人の登録・確認済みのメール・LDAP の connection でユーザーに結び付ける |

- 2段階認証は passkey / TOTP（と、2要素目に使える認証方式のプラグイン。ADR 0092）。要否は設定（2.8）。1要素目がメールなら、メールのコードは2要素目にしない（設定で外せない。13.5）
- SMS・音声の OTP は制限付きの認証器（SP 800-63B）として扱う。登録の応答で `restricted: true` を返し、realm の `disabled_methods` で止められ、
  Org のログインポリシーの `deny_restricted_authenticators` で Org に入れなくできる。SMS の事業者には宛先の番号とコードを、プッシュの中継には
  端末の宛先を渡す（0031 の例外。名前・メールアドレス・ユーザーの ID は渡さない。ADR 0104）
- OpenID4VP の検証者（`openid4vp`）は、ウォレットの要求の取得（`request_uri`）と応答（`direct_post`）を、方式のエンドポイント
  `GET`・`POST /v1/login/methods/{method}/endpoints/{endpoint}` で受ける。HTTP の形を外部の仕様が決める方式のための汎用の口で、
  セッションを要さず CrossOriginProtection の外に置く（`POST` には接続元ごとのレートリミットと応答時間の下限が効く）。
  提示（SD-JWT VC）は realm の信じる発行者の鍵と key binding で確かめ、失効（Token Status List）を確かめられない資格情報は既定で拒む。
  確かめた値はフローの状態にだけある鍵で暗号化して EphemeralStore に置き、ブラウザの `complete` で受け取る（ADR 0108）

#### メールアドレスは1つ以上必須

- 全ユーザーが確認済みのメールを1つ以上持つ。アカウントは所有確認の完了時に作る（それまでの登録内容はフローの期限内（既定10分）だけ保持）
- 最後の確認済みメールは削除できない。最小化モード（9.6）でも満たす。サービスアカウントは対象外
- 「確認済み」とみなす経路を realm で選ぶ。メールを送れない環境では `code` を無効にして OAuth と運営者による登録で運用する（この場合メールによる復旧は使えず、起動時と設定変更時に警告）

| 経路 | 送信 | 既定 |
|---|---|---|
| `code`（確認コード・リンク） | 必要 | 有効 |
| `oauth_provider`（プロバイダが確認済み） | 不要 | 有効 |
| `sso`（Org 専用 SSO の IdP） | 不要 | 有効 |
| `invitation`（招待リンクの受け入れ） | 不要 | 無効 |
| `admin`（運営者が登録） | 不要 | 有効 |

Org のポリシーで受け入れる経路を絞れる。

#### パスワード

| 設定 | 既定 |
|---|---|
| 最低長 | 15文字（2段階認証が必須なら 8文字）。文字種の組み合わせは強制しない |
| 漏洩済みパスワード | 登録・変更時に拒否、ログイン時に警告（k-匿名 API。使わない設定も可） |
| 2段階認証 | 任意（Org で必須にできる） |
| リカバリーコード | 発行する |

argon2id。パスワードのみのログインには警告 `single_factor`。レートリミットはアカウント単位と IP 単位。アカウント単位はアドレスと接続元の組で数え（`per_account`）、アドレス全体には
高めの上限（`per_account_total`）を置く。第三者が上限を使い切って本人を締め出すのを難しくする。
リバースプロキシの後ろでは `server.trusted_proxies` にプロキシの範囲を書き、接続元を X-Forwarded-For から求める（ADR 0088）。
クライアント証明書を TLS を終えるプロキシのヘッダーで受けるときは、それとは別に `server.client_certificates.proxies` を書く（ADR 0103）。

#### メールのコード・リンクの安全策

- **要求したフローに結び付ける**：要求した側だけが持つフロー ID と組み合わせたときだけ有効。フロー ID は要求側の Cookie（API ならレスポンス）にだけ渡し、通知には含めない。別端末での確認は、realm で許す場合のみ元の端末で承認する方式
- 有効期限 10分（既定）、1回限り、試行回数に上限。IAM にはハッシュだけを持つ

### 4.2 認証手段の追加と連携

- 連携はログイン済みの状態からのみ。**未ログインでメールが一致しても自動リンクしない**
- 1つのメールアドレスは1ユーザーにだけ紐付く
- メールの追加時は所有確認が必須。未確認のメールではログインできない

### 4.3 認証手段の削除

最後の認証手段と、最後の確認済みメールは削除できない。primary を消す前に別のメールを primary にする。

### 4.4 Org の決定と切り替え

Org フィーチャー（11.13）がオンのときだけ行う。

1. ユーザーを認証する
2. 候補：active な Membership を持ち、ログインポリシーを満たし、警告が `deny` にならない Org
3. 選ぶ順：明示的な指定（画面での選択）→ ログインの手がかりに結び付いた Org（複数あればその中の前回の Org、無ければ選択させる）→ 前回の Org → 個人 Org
   - 候補が空の場合（個人 Org の利用を禁止された Org 管理ユーザーで、入れる Org が無いなど）はログインを拒否する（`no_available_org`。本人確認後なので理由を返す）
4. `sessions.active_org_id` を更新する（切り替え時はセッション ID を入れ替える。必要なら step-up 認証）

| 手がかり | 結び付け |
|---|---|
| メールアドレス | Membership に結び付けたメール |
| OAuth / SSO | プロバイダが返したメールが結び付けたメールと一致（その場で HMAC を計算）。Org 専用 SSO ならその Org |
| passkey | `authn_credentials.preferred_org_id`（方式 passkey。ADR 0106） |
| IP | Org の `ip_allowlist`（将来） |

手がかりは優先度にすぎず、入れるかはポリシーで決まる。

ログインポリシーのうち強さと手段の条件（`min_aal`・`require_passkey`・`deny_restricted_authenticators`）は、使っている間も確かめる（ADR 0165）。足りない
セッションではその Org が使えず、発行済みのトークンも使えない。authorize はログイン画面へ回す。本人の API での設定で自分の今の認証が足りなくなるなら
`409 login_policy_lockout`。

連携先は認可要求（PAR で預けたものも）の `org`（Org の公開 ID）で、どの Org に向けたトークンかを指定できる（ADR 0142）。切り替えと同じ規則で入れることを
確かめるが、**セッションの active な Org は替えない**。入れなければ `access_denied`（無い・所属していない・停止中・ポリシーを区別しない）、その Org の寿命を
超えていれば再認証（`prompt=none` なら `login_required`）。トークンは向けた Org の状態と寿命で切れ、ほかの Org に向けたトークンには影響しない。

選ぶ画面に並べる Org は、`org_listing` を許した機密の連携先が、本人のアクセストークンを添えて `POST /oauth2/orgs` で得る（ADR 0143）。今入れる Org の
`id`・`kind`・`name` だけを、呼び出しのたびに確かめて返す。ログインポリシーは見ないので、選んだ後の認可で `access_denied` になることがある。

#### Membership に結び付けるメールアドレス

- Membership ごとに、その Org で使う確認済みのメールを1つ結び付けられる（未設定なら primary）。1つのメールを複数の Org に結び付けてもよい
- 招待では招待したアドレスが結び付く（受け入れに所有確認が必要）。本人も切り替えられる。Org のポリシーで所有ドメインに限定・切り替え禁止にできる
- **Org とその文脈の連携先に見えるのは結び付けたメールだけ**（ID トークンの `email`、通知の宛先）
- 結び付いたメールを消すには結び付け直しが必要。できなければ `email_bound_to_membership` で拒否

### 4.5 認可の判定

```
check(principal, action, resource, context) -> allow / deny
  resource: (type, id)。Org 全体なら (org, org_id) / context: active_org_id、IP、時刻
```

- 直接のロール + 所属 Group（ネスト有効時は祖先も）のロールのうち、範囲（Org 全体 / リソース / Org 階層有効時は親 Org）が合うものを合算する
- Org オフなら realm 全体の RBAC。実装は有効なフィーチャーに応じて起動時に組み立てる
- 付与には条件（ADR 0084 の条件の言語）を付けられる。条件付きの付与は、主体の認証の文脈（amr・要素数・認証時刻・リスク）が条件を満たすときだけ効く。文脈はセッションかサービスアカウントの認証から組み立て、無ければ満たさない。条件だけで拒んだときは理由のコード（`unmet`）を返す。権限の引き上げの検査も、今の文脈で条件を満たす付与だけを数える
- 管理 API の判定（`/v1/admin/authz:check`）は、主体の `sid` かアクセストークンを渡せば、IAM がその今のセッションから文脈を組み立てる（`attested`）。どちらも無ければ、realm の設定 `declared_context_clients` に載せたサービスアカウントの申告（`context`）だけを使い、申告は `attested` でない（付与の条件の `attested` と、名前空間・Org の要件を満たさない）。イントロスペクションは `amr`・`auth_time` に加えて、系列の今のセッションのリスクの点数（`risk`）を返す
- 一括の判定（`/v1/admin/authz:batch-check`）は、1 つの主体（と Org・文脈）について `checks` の (action, resource) を最大 `authz.batch_check_max`（既定 100、1000 まで）件まとめて判定し、同じ順で `authz:check` と同じ形の結果を返す。主体の付与の取得と文脈の組み立ては 1 回だけで、主体が使えなければすべてが `allowed: false` で同じ理由になる。一覧画面の行ごとのボタンの出し分けのように、同じ主体の多数の判定を 1 往復で済ませる
- 管理 API の判定の主体はユーザーかサービスアカウント（`principal_type: service_account`。フィーチャー `service_accounts` が動いているとき）。サービスアカウントは、削除・停止・有効期間の外・所属の Org が使えないときに `allowed: false` と理由のコードを返し、Group の所属・Org の範囲・リソースの範囲はユーザーと同じに扱う。文脈は、そのアクセストークン（管理 API 向けか自前の API 向け）を渡せばその認証から組み立てる（`attested`。amr は認証情報の種類、要素は 1）。API キーと `sid`・申告の文脈は使わない
- 本人の重要な操作（`me:methods`・`me:password`・`me:recovery_codes`・`me:delete`・`me:merge`・`me:accept_management`・`me:delete_org`・`me:delete_managed`）は付与を問わず、直近の認証（max_auth_age。5.4）を既定として求め、加えて名前空間 `me` と active な Org の要件を求める（`auth_within` などで操作ごとに厳しくできる）。満たさなければ今までどおり 401 `reauthentication_required`（フィーチャー acr がオンなら RFC 9470 の `WWW-Authenticate` を足す。11.15）。運営者の操作は管理 API の権限の判定で名前空間の要件が効く
- 付与で許した操作には、名前空間の要件（realm の設定。`/v1/admin/action-namespaces/{name}`、権限 `requirements:manage` は `resource_type = action_namespace` で名前空間に限れる）と Org の要件（Org の設定の `requirements`。階層がオンなら祖先の要件も）をすべて AND で求める。要件は `attested` を暗黙に AND し、名前空間の段階の境界は realm より厳しくする向きだけ。変えた後に自分がその設定を変えられなくなる要件は 409 `requirement_lockout` で拒む。要件は realm・Org ごとにキャッシュし、変更で捨てる。見ている条件（付与・名前空間・Org の要件）が残るリスクの種類は止められない（409 `risk_type_in_use`）
- 権限の名前は 2 つの空間に分ける（ADR 0121）。IAM 自身の権限はリソースに `.` を含まない（`users:read`）。連携先の権限は `<接頭辞>.<リソース>:<操作>`（`docs.doc:read`。接頭辞 32 文字・リソース 64 文字・操作 64 文字まで）で、接頭辞は realm に登録した **権限のカタログ**（`/v1/admin/permission-catalogs`、権限 `permission_catalogs:manage`）のもの。どちらでもない名前（`doc:read`）は使えない（`400 invalid_permission`）
- 独自のロールに入れてよい連携先の権限は、カタログにある権限と、カタログにあるリソースの `*` だけ（`400 unknown_permission`）。ロールが使っている権限をカタログから外すことと、使っているカタログを消すことはできない（`409 catalog_in_use`）。Personal Access Token のスコープと名前空間の要件は、権限を狭めるだけなので形だけを確かめる
- 連携先の権限の判定（`authz:check`・`authz:batch-check`）には、呼び出し元がその接頭辞のカタログの `authz:check`（`resource_type = permission_catalog`、`resource_id` = 接頭辞の付与か、realm 全体の付与）を持つことを求める。IAM 自身の権限の判定には realm 全体の `authz:check` が要る。連携先のサービスアカウントには自分のカタログの `authz:check` だけを渡す
- 将来 OpenFGA / Cedar 等に同じシグネチャで差し替えられる

### 4.6 認証情報の無効化

| 対象 | 個別 | 一括 |
|---|---|---|
| セッション | 指定を失効 | 全部 / 指定以外 |
| リフレッシュトークン | ファミリー単位 | ユーザー・クライアント単位 |
| passkey / 外部 ID 連携 | 指定 | 全部 |
| 認証方式のプラグインの認証情報（`crd_…`。ADR 0092） | 指定 | 全部 |
| パスワード | 無効化し再設定を必須に | ― |
| サービスアカウントの認証情報 | 指定 | 全部 |

- 侵害時の初動用に「全認証情報と全セッションを一括で無効化」も用意する
- 削除ではなく無効化（`revoked_*` を記録）。取り消し不可。passkey は credential_id の再登録も拒否する（退役した検索キー。ユーザーの消去でも残す。ADR 0106）
- その認証情報で認証したセッションも失効させ、Back-Channel Logout で通知する
- 本人は最後の1つを無効化できない。管理者はできる（以後は復旧手順で戻る）。Org 管理者は管理ユーザーとサービスアカウントのみ

### 4.7 停止

ユーザー・Org・サービスアカウント・Membership を、無期限または期間指定で止める。

- `starts_at`（省略で即時、未来なら予約。`scheduled: true` なら過ぎた時刻を即時にせず `400 start_in_past`）、`ends_at`（省略で無期限。代わりに `duration_seconds` で処理の時点からの長さを 1 秒から指定できる。ADR 0164）。複数を重ねられ、1つでも有効なら停止中
- 停止中かは**判定時に時刻から計算**する（スケジューラ不要）。セッション検証でも判定する（5.3）

| 種別 | 解除できる人 | 本人への表示 |
|---|---|---|
| `tos_violation` | 運営者 | 規約違反による停止と問い合わせ先 |
| `customer_request` | Org の管理者と運営者 | 管理者による停止 |
| `security_risk` | セキュリティ担当（自動停止は期限付き） | 一時停止と復旧手順。**根拠は見せない** |
| `billing` | 課金システム（`external_ref` で冪等）と運営者 | 契約・支払いの確認。契約の解除や不正で Org そのものを止めるときに使う。未払いは entitlements の利用権の一時停止で表し、ここでは止めない（ADR 0131） |

- 種別は realm で追加できる（設定 `security.suspension_categories`。一覧は `GET /v1/admin/suspension-categories`）。別種別が重なれば全部解除されるまで止まる。本人にはコードだけを返し `reason` は見せない。監査ログ・SIEM には種別と `reason` の両方を出す
- 影響
  - ユーザー：ログイン不可。既存のセッション・リフレッシュトークンも無効。Back-Channel Logout で通知
  - Org：メンバーが入れない。その Org を active にしているセッションは、個人 Org に切り替えるまで Org の操作ができない。その Org のサービスアカウントも無効。管理ユーザーも止めるかは停止時に選ぶ（既定は止める）
  - サービスアカウント：認証不可。発行済みのトークンも無効
  - Membership：その Org にだけ入れない
- 停止できる人：運営者はすべて。Org の管理者はその Org の Membership・管理ユーザー・サービスアカウント
- 個人 Org は個別に停止できない。本人は自分の停止を解除できない

### 4.8 有効期間

ユーザー・Membership・サービスアカウント・Org に `valid_from`（省略時は作成時から）/ `valid_until`（省略時は無期限）を持たせる（入社日から、契約終了日まで、など）。

- 使えるのは「有効期間内」かつ「停止中でない」とき。判定は停止と同じく時刻から計算する
- 停止との違い：有効期間は本来使える期間で対象ごとに1つ。停止は措置で重ねられる
- ロールの付与と Group の所属にも同じ形で持たせられる（ADR 0138）。期限が来た行は後始末で消える。期限付きで持つ権限は、その期限を越えて人に渡せない
- 時刻の境界でのイベント（有効化、期限切れ、停止の開始、Quota の付与の開始・終了など）は `scheduled_events` に予約し、outbox 経由で出す。**アクセスの可否はこの処理の遅れに左右されない**

### 4.9 Org の制約と拒否理由

| 段階 | 問い | 制約 | 判定のタイミング |
|---|---|---|---|
| 所属の前提条件 | この人をこの期間所属させてよいか | Quota（11.14）、ドメイン（11.3）、管理ユーザーの制約、有効期間 | Membership の作成・変更時 |
| 入場の条件 | 今この方法で入ってよいか | ログインポリシー、停止、警告 | ログイン・切り替え時（停止・警告と、強さの条件は使っている間も） |

どちらの前にも、操作する人の権限判定（例：`org:invite`）がある。

| 拒否理由コード | 意味 |
|---|---|
| `suspended.<category>` | 停止中 |
| `outside_validity` | 有効期間外 |
| `quota_exceeded` | 上限超過（不足する期間と人数を添える） |
| `policy.<type>` | ログインポリシーを満たさない |
| `passkey_not_allowed` | 認証器が realm の段の認証器のポリシーで許されない（9.4。署名を確かめた後） |
| `warning_denied.<code>` | 警告が deny |
| `permission_denied` | 権限なし |
| `no_available_org` | 入れる Org が無い（4.4） |
| `last_owner` / `managed_user` / `email_bound_to_membership` / `leave_blocked_by_hook` | 4.10、4.4 |

複数該当すればすべて返す。コードは公開の契約（11.10）。

#### 開示のルール（ADR 0022）

| 段階 | 返すもの |
|---|---|
| 本人確認の前 | `authentication_failed` のみ。存在しない・違う・停止中などで**応答も応答時間も変えない** |
| 本人確認の後 | 本人に拒否理由のコード |
| 管理 API | 権限の範囲で詳細 |

招待・Membership の操作は、認証済みで権限のある呼び出しなので理由（`quota_exceeded` など）をそのまま返す。マジックリンクの要求は常に「送信しました」。登録済みアドレスでの新規登録は画面で区別せず `account_exists` 通知を出す。事情（停止など）は通知で伝える。

### 4.10 退会と削除

#### Org からの退会

| ユーザー | 本人による退会 |
|---|---|
| 個人ユーザー（共有 Org から） | **常に許可**（Org は恒久的には止められない） |
| Org 管理ユーザー（所有元から） | 不可 |
| Org 管理ユーザー（ゲスト参加先から） | 許可（所有元が制限できる） |
| 個人 Org | 不可 |

- Org には常に1人以上の `owner`。最後のオーナーは譲るか Org を削除するまで抜けられない
- ホスト側の事情による一時的な保留はフック `pre_membership_end` で行う
- 退会は `valid_until` の設定（予約可）と `ended_reason` の記録で表す。その Org の Group 所属とロール付与を外し、active にしているセッションは個人 Org に切り替える。Quota の枠は退会の時刻から空く。再参加は新しい招待で
- Org の管理者による除名も同じ処理で、`ended_reason = removed`

#### アカウントの削除

- 本人による削除は個人ユーザーのみ。共有 Org の最後のオーナーの間は不可
- 猶予期間（既定30日）の間はログイン不可、本人確認で取り消せる
- 猶予後：Membership 終了、個人 Org 削除、認証情報・セッション削除、**データ鍵の削除（crypto-shredding）**、メールのインデックス削除（再登録可能に）、ID は墓標として残す、`user.deleted` と Back-Channel Logout
- 運営者は `legal_hold` で消去を保留できる
- 運営者による削除も同じ流れで、猶予期間の有無は運営者が選ぶ

#### Org の削除

オーナーか運営者が行う（猶予期間あり）。全 Membership を `org_deleted` で終了し、サービスアカウント・Group・ロール・Quota・ポリシーを削除する。管理ユーザーは削除するか個人ユーザーとして解放するかを選ぶ（既定は削除）。

### 4.11 管理権限

管理権限も authz のロールで表す（専用の判定は作らない）。

| realm の運営者ロール | できること |
|---|---|
| `realm:owner` | すべて。運営者ロールの付与、規約の版の登録（`terms:manage`。ADR 0158） |
| `realm:admin` | ユーザー・Org の管理、`tos_violation` の停止・解除、監査ログの照会（`audit:read`） |
| `realm:security` | `security_risk` の停止・解除、無効化、監査ログの照会と IP・User-Agent の全文の復号（`audit:read_client_data`） |
| `realm:support` | 状態の閲覧、復旧手続き（個人情報の復号は不可） |
| `realm:billing` | Quota の付与、`billing` の停止・解除、課金のプラン・利用権・シートの管理（`entitlements:manage`。ADR 0131）（課金連携用のサービスアカウント向け） |

- 運営者ロールは `org_id` が NULL のロール付与で表し、ホスト先が独自のロールを追加できる。停止の種別ごとの解除権限は、これらのロールの permission として定義する
- Org のロール：`org_role` を Org 範囲の既定ロールに対応させる。`owner`（削除・譲渡・全設定、SCIM の `org:provision`）、`admin`（招待・除名・Group とロール、サービスアカウント、`customer_request` の停止）、`member`。Group と所属の参照だけは `org:groups.read`（ADR 0085）
- アクセスの棚卸し（フィーチャー `access_review`。ADR 0139）：`org:roles` と `org:groups` を持つ人が、Org の範囲の付与と Group の所属の写しを 1 件ずつ見直し、残すか外すかを記録する。期限までに見直されなかったものは、始めるときに Org が選んだとおりに残すか外す
- 個人情報の復号は独立した権限 `pii:read`。監査ログの IP・User-Agent の全文の復号も、照会（`audit:read`）とは別の権限 `audit:read_client_data`（ADR 0100）
- 参照は読み取りの権限で渡す（ADR 0097）：`users:read`・`sessions:read`・`roles:read`・`groups:read` は admin・security・support、
  `connections:read` は admin・security、`signing_keys:read` は security。運営者によるメールの操作は `users:emails`（admin）
- 管理操作には強い認証と直近の認証（`max_auth_age`）を求める。管理者のセッションは短くする。強い認証は、この iam に登録した passkey（`amr` に `hwk`）での認証で、外部 IdP（Org の SSO を含む）だけのログインでは管理 API を使えない（`security.operator.require_passkey`、既定でオン。ADR 0152）
- 緊急時は Storage と KeyStore に直接触れる CLI を使う（実行は重要イベントとして全運営者に通知）。常設の緊急用アカウントは作らない
- Org を作れる人：`anyone`（既定）/ `operators_only` / `invite_only`

### 4.12 アカウント復旧

| 経路 | 対象 |
|---|---|
| リカバリーコード（最初の強い認証手段の登録時に10個発行、表示は1回、argon2id） | 全員 |
| 確認済みメール | 個人ユーザー |
| Org 管理者が発行する復旧リンク | Org 管理ユーザー |
| 運営者が IAM の外で本人確認して発行する復旧リンク | 上記で戻れない人 |

- realm で有効な経路を選び、Org は弱い経路を禁止できる
- メールによる復旧には待機期間（既定なし、Org で設定。期間中は本人が取り消せる）・全連絡先への通知・警告 `recovered_via_email` を組み合わせる
- `security_risk` で停止されたユーザーは、この流れで認証手段を入れ替えた後、セキュリティ担当が停止を解除する
- 本人確認後は**新しい認証手段の登録しかできない復旧専用のセッション**を出す。登録後は全セッションを失効、古い手段の無効化を勧め、新しいリカバリーコードを出す
- 復旧の要求への応答も開示のルール（4.9）に従う

### 4.13 管理 API（概要）

```
POST   /v1/admin/users/{id}/sessions:revoke
POST   /v1/admin/users/{id}/credentials/{cred_id}:revoke | credentials:revoke-all
POST   /v1/admin/service-accounts/{id}/credentials/{cred_id}:revoke
POST   /v1/admin/{users|orgs|service-accounts|memberships}/{id}/suspensions   {category, reason, starts_at, ends_at}
GET    /v1/admin/{users|orgs|service-accounts|memberships}/{id}/suspensions
POST   /v1/admin/suspensions/{id}:lift
GET    /v1/admin/suspension-categories                                        使える種別と、呼び出した人が使えるか
PATCH  /v1/admin/{users|orgs|service-accounts|memberships}/{id}               {valid_from, valid_until}
GET    /v1/admin/orgs/{id}/quotas
POST   /v1/admin/orgs/{id}/quota-grants | PUT …/quota-grants/external/{ref} | DELETE …/quota-grants/{grant_id}
POST   /v1/admin/notifications/{id}:claim
POST   /v1/me/sessions/{id}:revoke | /v1/me/credentials/{id}:revoke
GET    /v1/admin/users?email=&connection=&subject=&status=&org_id=&created_from=&created_before=&after=&limit=
POST   /v1/admin/users:import                                                 {users: [{external_id, email, email_verified, disabled, password_hash}]}
GET    /v1/admin/users/{id}[?include_pii=true] | …/sessions | …/memberships | …/role-bindings | …/groups
POST   /v1/admin/users/{id}/sessions:revoke-all
POST   /v1/admin/users/{id}/emails | …/emails/{email_id}:remove | …/emails/{email_id}:make-primary
GET    /v1/admin/service-accounts/{id}/role-bindings | …/groups
GET    /v1/admin/orgs?name_prefix=&parent_id=&kind=&status=&after=&limit=
GET    /v1/admin/connections | GET・PUT /v1/admin/connections/{id} | POST /v1/admin/connections/{id}:delete
GET    /v1/admin/signing-keys
GET・POST /v1/admin/terms-versions | POST …/{id}:retire | GET /v1/admin/users/{id}/terms
```

管理操作は理由の入力を必須にし、すべて監査ログに出す。

一覧・取得・検索（ADR 0097）：

- 一覧は公開 ID の順のカーソル（`after`・`next_cursor`、1 回 200 件まで）。絞り込みはすべて AND で、無い Org などを指せば空の一覧
- メールの検索はブラインドインデックスの完全一致だけ（9.5）。Org の名前は平文なので前方一致（バイトで比べる）
- メールアドレスは詳細で `include_pii=true` と `pii:read` のときだけ復号し、`user.pii_read` を監査ログに残す。ほかの参照は監査ログに残さない
- `sessions:revoke-all` は全セッションの失効だけで、認証情報は残す（侵害時の初動は `credentials:revoke-all`）
- 運営者によるメールの操作（確認の経路 `admin`）は outranks の判定をし、本人と同じ不変条件（primary・最後の確認済みメール・
  最後の認証手段・Membership に結び付けたメール）を守る
- connection の削除は、有効な外部 ID の紐付けがあれば既定で断る（`revoke_identities` で無効化してから消す）。Org 専用 SSO の
  connection は参照だけ
- 署名鍵の一覧は kid・アルゴリズム・状態・時刻だけで、鍵の値は出さない

## 5. トークンとセッション

### 5.1 トークン

- ブラウザ：サーバーサイドセッション（Cookie）
- 連携先：**ID トークンは JWT**（9.3）。**アクセストークンは不透明**で、イントロスペクション（RFC 7662）で確認する（ADR 0021）。リソースサーバーは結果を 5.3 の上限以内でキャッシュしてよい
- フィーチャー `form_post`（既定オフ。ADR 0124）なら、認可要求の `response_mode=form_post` を受け、応答を 1 回限り・1 分で預けて
  `/oauth2/authorize/form_post` の自動 POST の画面で redirect_uri に返す（ログイン後の応答はそのセッションに結び付ける）
- フィーチャー `jwt_access_tokens`（既定オフ。ADR 0123）なら、連携先ごとの `jwt_access_tokens` でアクセストークンを RFC 9068 の JWT（`typ: at+jwt`、
  連携先の `id_token_signed_response_alg`）にできる。トークンの行は残し、iam の側の検証と失効は今までどおり即時。JWKS だけで確かめるリソースサーバーには、
  失効が `exp` まで届かない。Token Exchange のトークンは不透明のまま
- ID トークンのクレーム：`sub`、`org_id`（Org オンのみ）、`amr`、`sid`、`email`（4.4）、`acr`（フィーチャー acr。11.15）。Group / Role は載せない
- フィーチャー `standard_claims`（既定オフ。ADR 0127）なら、スコープ `profile`・`phone`・`address` で、カスタム属性に対応付けた標準クレーム（11.7）を ID トークンと UserInfo に載せる
- リフレッシュトークンはローテーションし、再利用を検知したらファミリーごと失効。認可コードの使い回しでも、そのコードから出したトークンを失効させる（ADR 0169）
- ログイン画面から、ログインせずに連携先に戻れる（`access_denied`。ADR 0169）
- フィーチャー `offline_access`（既定オフ。ADR 0126）なら、連携先ごとの `offline_access` で、`offline_access` のスコープを求めた認可を
  ログインの系列から切り離す。ログアウト・セッションの期限では失効せず、使うたびにユーザーの状態・認可に使った認証情報・連携先・Org を確かめる。
  無操作の期限（`oidc.offline_idle_ttl`、既定 30 日）と認可の寿命（`oidc.offline_max_ttl`、既定 365 日）で切れ、本人は連携先ごとに取り消せる
- 本人の Personal Access Token（`iampat_…`）も不透明で、イントロスペクションで確かめる（連携先に結び付かない。11.18）
- イントロスペクションは主体の種類（`principal_type`：`user` か `service_account`）を返す。サービスアカウントのトークンは
  認証の方式（`amr`）と時刻（`auth_time`）も返す。サービスアカウントの API キーは、フィーチャー `api_key_introspection`（既定オフ、
  前提は `service_accounts`）が動いているときだけ確かめられる（`token_type: api_key`。`aud`・`scope` は無い。ADR 0120）

### 5.2 セッション ID

| 値 | 形 | 用途 |
|---|---|---|
| セッション ID（公開） | `ses_…` | 一覧・失効の指定、ログの相関、`sid` |
| トークン（秘密） | `<ID>.<256bit 乱数（crypto/rand）>` | Cookie / Bearer。DB には秘密部分の SHA-256 のみ。定数時間で照合 |

- ログには公開 ID だけを出す。秘密部分はどこにも出さない
- Cookie：`__Host-`、`Secure`、`HttpOnly`、`SameSite=Lax`、`Path=/`、`Domain` なし。別ドメインのアプリには Bearer
- ID の入れ替え：ログイン成功時、step-up 時、Org 切り替え時、一定時間ごと
- OIDC の `sid` はログインの系列の ID（最初のセッションの ID）。ID を入れ替えても変わらず、連携先のトークンは系列の今のセッションが使える間だけ使える（ADR 0066）
- 失効の契機：ログアウト、本人・管理者による失効、パスワード・認証手段の変更時（他のセッションを一括失効）
- 失効は Storage に書いてからキャッシュを消す。ログインの系列が終われば Back-Channel Logout で `sid` を通知する（ADR 0066）。
  送り先は既定で公開のアドレスに限り、社内のアドレスは `oidc.backchannel_logout.allow_private_networks` で許す（ADR 0161）
- 系列の終わりは、ログアウト・失効・寿命・無操作のどれでも `session.ended` を 1 回だけ監査ログに残す。停止・有効期間の外ではセッションが失効せず、解ければ同じ系列が続くので、終わりとしては残さない（ADR 0136）
- 連携先からのログアウト（RP-Initiated Logout）と、ブラウザでの通知（Front-Channel Logout）は 5.6
- 将来：端末に結び付けたセッション（Device Bound Session Credentials など）

### 5.3 セッション検証とキャッシュ

セッション（とアクセストークン）の検証では、セッションの失効・期限、主体の停止・有効期間、認証に使った認証情報の無効化、active な Org と Membership の状態をすべて確認する。

- 結果を「セッションの有効性」として EphemeralStore にキャッシュする。変更時に即削除（ベストエフォート）し、**TTL を必ず付ける**
- **保証値：変更が検証に反映されるまでの遅れは最大 N 秒**（既定30秒、ホスト先が設定）
- 次に状態が変わる時刻もキャッシュに持たせ、過ぎたら再検証する

### 5.4 セッションの寿命

| 項目 | 既定 |
|---|---|
| `absolute_lifetime` | 30日 |
| `idle_timeout` | 7日 |
| `remember_me_lifetime` | 90日（無効化可） |
| `max_auth_age` | 15分 |
| `refresh_token_lifetime` | 30日 |
| `access_token_lifetime` | 15分 |

- 2.8 の階層で設定する。管理者とサービスアカウントは短い既定値
- セッションを結んだ認証の強さ（AAL。11.15）ごとに、ホストの設定 `security.session.by_aal` で上限を置ける（短くするだけ。
  offline_access の認可の `offline_*` も同じ。ADR 0134）。AAL の中の細かい段階（passkey のプロバイダー・attestation・同期型か）は
  `lifetime_classes` で足し、AAL の値を項目ごとに上書きする（AAL と `acr` は変えない）。認証し直せば、そのときの強さで決め直す
- 切り替え先の Org の寿命を超えていれば再認証を求める。設定の変更は既存セッションにも 5.3 の上限内で反映する

### 5.5 連携先

- 当面はホスト先が管理 API で登録したファーストパーティのみ。同意画面なし、動的クライアント登録なし
- 認可コードフローには PKCE（S256）を求める。機密の連携先は、連携先ごとに外せる（`pkce_optional`、既定 false。ADR 0168）。送ってきた PKCE は必ず確かめる
- 入力の限られた端末向けに、Device Authorization Grant を連携先ごとに許せる（フィーチャー `device_flow`。11.16）
- 機密の連携先ごとに CIBA（poll・ping）を登録できる（フィーチャー `ciba`。11.19）
- 将来のサードパーティ開放に備え `clients.trust_level` を持つ
- ログアウトに関わる登録：`post_logout_redirect_uris`（完全一致）、`backchannel_logout_uri`（5.2）、`frontchannel_logout_uri` と
  `frontchannel_logout_session_required`（5.6。フィーチャー `oidc_logout`）
- 機密の連携先ごとに、Token Exchange で許す aud・受け付ける元の連携先・なりすましの可否を管理 API で置く（既定は何も許さない。5.7）
- 連携先ごとに、認可要求を PAR で送らせられる（`require_pushed_authorization_requests`。フィーチャー `par`。5.10）

#### 5.5.1 連携先を使える人の絞り込み

OIDC の連携先・SAML の SP・WS-Federation の RP ごとに、使える Org・Group・人を絞れる（ADR 0149）。会社が契約した他社のツールを、
その会社の人だけに開くため。

- 絞り込みが無ければ realm の全員が使える。あれば足した相手のどれかに当たる人だけで、相手が無ければだれも使えない
- Org と Org の Group は、その Org に向けたログイン（active な Org か、認可要求の `org`）だけに当たる。人はどの Org でも当たる
- 認可要求・コードの交換・リフレッシュ・Token Exchange・トークンの検証・Device Authorization Grant と CIBA の承認・SAML の SSO・
  WS-Federation のサインインのすべてで確かめる。断れば `app_access.denied` を監査ログに残す（発行済みのトークンの検証を除く）
- 相手の Org・Group・人が消えても絞り込みは残る（開かない）。連携先を消せば絞り込みも消える
- 管理 API は `/v1/admin/app-access/{kind}/{id}`（`clients:manage`）。組み込みの連携先（運営者の画面）は絞れない

### 5.6 連携先からのログアウト

フィーチャー `oidc_logout`（既定オフ。ADR 0094）。OpenID Connect RP-Initiated Logout 1.0 と Front-Channel Logout 1.0。

- `end_session_endpoint`（`/oauth2/end_session`、GET と POST）：`id_token_hint`（この realm が発行した ID トークン。期限切れも
  受け付け、署名・`typ`・`iss`・`aud` を確かめる）、`client_id`、`post_logout_redirect_uri`（登録と完全一致のときだけ。
  連携先が分からなければ拒む）、`state`、`ui_locales`（画面の言語）、`logout_hint`（使わない）。正しくない要求は戻り先に
  戻さず、画面で止める
- `id_token_hint` の `sid` と `sub` がブラウザのセッションと合えば、確かめずにセッションを失効させる。合わない・無いときは
  ホスト型の確認の画面を出す（要求は EphemeralStore に預け、フォームにはその ID だけを入れる。1回限りで、同じセッションで
  だけ通る。答えは CrossOriginProtection の内側）。失効は `POST /v1/logout` と同じで、系列が終わり Back-Channel Logout を送る
- 完了の画面で、終えた系列の認可を持つ連携先の `frontchannel_logout_uri` を iframe で開き（`session_required` なら `iss` と
  `sid` を付ける）、読み終えたら戻り先に移る。開くものが無ければすぐ 302 で戻す。CSP の `frame-src` は開く連携先の
  オリジンだけ。`frontchannel_logout_uri` のオリジンは `redirect_uris` のどれかと同じであること
- 複数 realm（11.1）でも realm ごとの issuer・鍵・連携先・セッションで動く

### 5.7 Token Exchange

RFC 8693。token エンドポイントで受け、不透明なアクセストークンだけを発行する（ADR 0099）。

- 委任（`token_exchange`）：本人のアクセストークンか ID トークンを、行為者（`act`）付きのトークンに替える。aud は連携先ごとの許可の中から選び（RFC 8707 の `resource` も可）、スコープは縮めるだけ。重ねられるのは 4 回まで
- なりすまし（`impersonation`）：運営者が自分のトークンと `requested_subject` で本人のトークンを得る。権限 `users:impersonate`・outranks・step-up（直近の多要素の認証）・レートリミットを満たしたときだけ。寿命は短く（既定 10 分）、監査ログと本人への通知を残す
- なりすましの依頼と許諾（ADR 0135）：なりすましには、運営者が先に作った依頼（`POST /v1/admin/impersonation-requests`。本人・連携先・理由・根拠の参照・代理する時間）が承認済みで期限内であることが要る（トークンの交換に `impersonation_request` を添える）。承認の経路は 2 つ：本人の承認（既定。本人は `/v1/me/impersonation-requests` で見て、承認・拒否・取り消しする）と、本人の許諾なしの運営者の承認（`oidc.impersonation.unconsented.enabled` のときだけ。必須数は `unconsented.approvers`。依頼者は承認できない。本人への通知は期限つきで保留できる）。代理できる時間は承認から `window` で、なりすましのトークンはその終わりを超えない。依頼の取り消しは発行済みのトークンにも次の検証から効く。時間の既定・上限は設定（`oidc.impersonation.request`）と連携先ごとの許可（`impersonation_window_default`・`impersonation_window_max`）で変えられる
- 交換の認可は元の認可（`parent_id`）とログインの系列に結び付ける。元の失効・系列の終わり・本人が使えなくなることは交換したトークンにもすぐ効く。リフレッシュトークンは出さない
- イントロスペクションは `act`・交換の `aud`、なりすましには `impersonation: true` と、依頼（`impersonation_request`）・本人の承認の有無（`impersonation_consented`）・代理できる時間の終わり（`impersonation_ends_at`）を返す

### 5.8 WS-Federation

フィーチャー `wsfed`（既定オフ。ADR 0110）。WS-Federation 1.2 のパッシブ要求者プロファイルで、iam が IdP（STS）になる。

- `GET /wsfed` の `wa=wsignin1.0`：`wtrealm` が登録にあり、`wreply` が無いか登録と完全一致のときだけ受ける。応えられない引数
  （`wreq`・`wreqptr`・`wauth` など）と重ねた引数も拒み、どの誤りも RP に戻さずに 400 の画面にする。ブラウザのセッション（`wfresh` を満たすもの）が
  無ければ、要求を EphemeralStore に封をして預けてログイン画面へ回し、`/wsfed/resume` で RP の登録を確かめ直す
- 応答は `wreply` へ自動で POST する画面（`wa`・`wresult`・`wctx`。CSP の `form-action` は `wreply` のオリジンだけ）。`wresult` は
  WS-Trust 2005/02 の RSTR に、SAML 1.1（既定）か SAML 2.0 の bearer の Assertion を入れたもの。Audience は `wtrealm`、主体は
  公開のユーザー ID、クレームは RP ごとの対応（メールは確認済みのものだけ。Org の文脈では Membership に結び付けたもの。4.4）
- Assertion とメタデータ（`/FederationMetadata/2007-06/FederationMetadata.xml`）は realm の ES256 の鍵で XML 署名する（9.3）。
  フィーチャー `rs256` なら RP ごとの `signing_alg: RS256` で、Assertion を RS256 の鍵の RSA-SHA256 で署名する（ADR 0125）
- `wa=wsignout1.0`：登録済みの `wtrealm` と `wreply` のときだけ、確かめずにセッションを失効させて戻す（`POST /v1/logout` と同じ）
- RP は管理 API（`/v1/admin/wsfed/relying-parties`、`clients:manage`）で realm ごとに登録する

### 5.9 SAML 2.0 の IdP

フィーチャー `saml_idp`（既定オフ。ADR 0115）。SAML 2.0 の Web Browser SSO と Single Logout で、iam が IdP になる。Entity ID は realm の issuer。

- `/saml/idp/sso`：AuthnRequest を HTTP-Redirect（GET）と HTTP-POST（POST）で受ける。Issuer が登録した SP で、ACS（URL・番号）が登録と完全一致し、
  署名（あれば必ず確かめる。SP ごとに必須にできる）が SP の証明書で確かめられるときだけ受け、どの誤りも SP に戻さずに 400 の画面にする。
  署名を確かめた後は署名を確かめた要素からだけ読む（XML Signature Wrapping を防ぐ）。要求の ID は 1 回だけ
- HTTP-POST の要求は Lax の Cookie が届かないので、封をして預けて `/saml/idp/sso/resume` へ 303 で回す。ForceAuthn・RequestedAuthnContext
  （acr。11.15）をセッションが満たさなければログイン画面へ回し、IsPassive なら NoPassive を返す。応えられない内容は ACS へ失敗の Response で返す
- 応答は ACS へ自動で POST する画面（CSP の `form-action` は ACS のオリジンだけ）。bearer の Assertion（Audience は SP の Entity ID、NameID は
  公開のユーザー ID・確認済みのメール・属性・transient、属性は SP ごとの対応）を realm の ES256 の鍵で XML 署名する（Assertion・Response。9.3。フィーチャー `rs256` なら SP ごとの `signing_alg: RS256` で RSA-SHA256。ADR 0125）。
  SP の RSA の証明書があれば AES-128-GCM と RSA-OAEP で暗号化する
- IdP-initiated（`/saml/idp/init`）は SP ごとに許したときだけ
- `/saml/idp/slo`：署名した LogoutRequest の本人（NameID・SessionIndex）がブラウザのセッションの本人ならセッションを失効させ（`POST /v1/logout` と同じ）、
  SP の SLO へ署名した LogoutResponse を返す。ほかの SP への伝播はしない
- SP は管理 API（`/v1/admin/saml/service-providers`、`clients:manage`）で realm ごとに登録する。メタデータは `/saml/idp/metadata`（署名付き）

### 5.10 PAR・メタデータ・自前の API に向けたトークン

ADR 0112。

- PAR（RFC 9126。フィーチャー `par`、既定オフ）：`POST /oauth2/par` で連携先を token エンドポイントと同じ方法で認証し、
  authorize と同じ規則で確かめた認可要求を EphemeralStore に封をして預け、`request_uri`（既定 1 分、`oidc.par_request_uri_ttl`）を返す。
  authorize の `request_uri` は、認可コードを出すまで何度でも開け、コードは 1 つだけ出す（ADR 0169）。預けたパラメーターだけを読む。連携先の登録か realm の設定
  （既定の realm は `realm.require_pushed_authorization_requests`）で、PAR を通らない認可要求を拒める
- メタデータ：`/.well-known/oauth-authorization-server`（RFC 8414。Discovery と同じ内容）と `/.well-known/oauth-protected-resource`
  （RFC 9728。IAM 自身の UserInfo）。パスのある issuer（11.1）には `/.well-known/…/realms/{slug}` でも答える。UserInfo の `401` に
  `resource_metadata` を付ける
- 自前の API（RFC 8707。フィーチャー `resource_indicators`、既定オフ）：管理 API `/v1/admin/oauth/resources`（`clients:manage`）で
  realm にリソース（URI・スコープ・要求してよい連携先とサービスアカウント）を登録する。認可コードフローと
  サービスアカウントの `POST /v1/admin/token` で `resource` を 1 つ指定すると、アクセストークンの `aud` はその URI、スコープは
  リソースのスコープから選ぶ。token エンドポイントの `resource` は認可で選んだものだけ。違えば `invalid_target`
- リソースに向けたトークンは UserInfo と管理 API では使えない。イントロスペクションは `aud` とスコープを返す。Org に属するサービスアカウントのトークンは Org の公開 ID（`org_id`）も返す（Org が使えなければ `active: false`）。リソースの削除・
  許可の取り消し・フィーチャーの無効化は、発行済みのトークンにも次の検証から効く
- リソースの `introspection_clients`（連携先の client_id）を置くと、`aud` にそのリソースを含むトークンは、載せた連携先の
  イントロスペクションにだけ `active: true` を返す。空なら認証した連携先ならどれでもよい（ADR 0120）

### 5.11 送信者制約トークン

フィーチャー `dpop`（DPoP、RFC 9449）と `mtls_client_auth`（OAuth の mTLS、RFC 8705）。どちらも既定オフ（ADR 0113）。

- token エンドポイントで、DPoP の証明の鍵（`jkt`）と、`tls_client_certificate_bound_access_tokens` の連携先のクライアント証明書
  （`x5t#S256`）をアクセストークンに結び付ける。公開クライアントはリフレッシュトークンも結び付け、次のリフレッシュで同じ鍵・証明書を求める。
  認可コードの交換・リフレッシュ・Device Authorization Grant・CIBA・Token Exchange で同じ。イントロスペクションは `cnf` を返す
- DPoP の証明は `typ`・`alg`・公開鍵の `jwk`・署名・`htm`・`htu`・`iat`・`jti`（EphemeralStore で1回だけ）を確かめる。`require_nonce` なら
  `DPoP-Nonce` で iam の nonce を求める。`dpop_bound_access_tokens` の連携先は証明が要る。認可要求の `dpop_jkt` を受ける。
  PAR（5.10）は PAR の要求の証明の鍵か本文の `dpop_jkt` を預ける。自前の API に向けたトークン（5.10）も同じく結び付ける
- mTLS の連携先の認証は `tls_client_auth`（`oidc.mtls.trust_anchors` までの連鎖と、DN か SAN の 1 項目の照合）と `self_signed_tls_client_auth`
  （JWKS の鍵と証明書の鍵の一致）。証明書は ADR 0103 の専用の待ち受けかプロキシのヘッダーで受ける。`oidc.mtls.endpoint_url` があれば
  Discovery に `mtls_endpoint_aliases`
- iam の資源：UserInfo と管理 API（DPoP に結び付けたサービスアカウントのアクセストークン）は、結び付けたトークンに同じ鍵の
  `Authorization: DPoP` と証明（`ath` 付き）、同じクライアント証明書を求める。フィーチャーが止まっていれば結び付けたトークンは通さない

### 5.12 FAPI 2.0 Security Profile

フィーチャー `fapi2`（既定オフ。ADR 0117）。連携先の `fapi2_security_profile` か realm の設定（既定の realm は
`realm.fapi2_security_profile`）で有効にした連携先に、FAPI 2.0 Security Profile を強いる。前提は `par` と、`dpop` か `mtls_client_auth`。

- 連携先の条件（登録で `invalid_client_metadata`、後から崩れたら認証で `invalid_client`）：`private_key_jwt`・`tls_client_auth`・
  `self_signed_tls_client_auth` だけ、`dpop_bound_access_tokens` か `tls_client_certificate_bound_access_tokens`、ES256 の ID トークン、
  https の戻り先、Device Authorization Grant なし、JWKS の鍵は PS256（RSA 2048 bit 以上）・ES256（P-256）・EdDSA（Ed25519）
- 実行：PAR の必須（5.10）、client assertion と DPoP の証明の `alg` は PS256・ES256・EdDSA、client assertion の `aud` は issuer の文字列だけ、送信者制約の無いトークンを出さない（5.11）、
  認可コードは 60 秒以下、リフレッシュトークンはローテーションしない（同じものを認可の期限まで使え、応答に新しいものを入れない）
- 認可応答（成功とエラー）には、どの連携先にも `iss`（RFC 9207）を付け、Discovery に `authorization_response_iss_parameter_supported`。
  realm で有効なら、Discovery の認証方式・アルゴリズムは強いるものだけ
- Message Signing（JAR・JARM・HTTP Message Signatures）は持たない
### 5.13 Workload Identity Federation

フィーチャー `workload_identity`（既定オフ。`service_accounts` に依存。ADR 0116）。CI・Kubernetes・クラウドのワークロードが、基盤の署名した
JWT をサービスアカウントのアクセストークン（11.2）に替える。秘密をワークロードに置かない。

- 管理 API `/v1/admin/workload-identity/providers`（`service_accounts:manage`）で発行者（`issuer` の完全一致、`audiences`、鍵は固定の `jwks`・
  `jwks_uri`・Discovery のどれか、`algorithms`、`max_token_lifetime`、`disabled`）を、`…/{id}/bindings` で結び付け（サービスアカウントと条件）を置く。
  結び付けを作るには、そのサービスアカウントのロールの権限をすべて持つこと
- 条件は 1〜20 個の AND。`claim`（JSON Pointer）の値（文字列だけ）を `equals`・`in`・`prefix` で比べる。式の評価はしない。空の条件は受けない
- 交換は `POST /v1/admin/token` の RFC 8693（`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`、`subject_token_type` は `…:jwt` か
  `…:id_token`）。クライアントの認証は付けない。alg（RS*・PS*・ES*・EdDSA。none と HS* は無い）、署名、`iss`・`aud`・`exp`・`nbf`・`iat`（ずれ 60 秒）、
  寿命の上限、`jti` の 1 回だけ（EphemeralStore）を確かめ、条件を満たす結び付けを選ぶ（2 つのサービスアカウントに当たれば `client_id` で選ぶ）。
  失敗は理由を区別せず `invalid_grant`。`resource`・`scope`（5.10）と DPoP（5.11）は client credentials と同じ
- JWKS は https で、公開のアドレスにだけ、転送に従わずに取得し（5 秒、256 KiB）、EphemeralStore に 1 時間置く。知らない `kid` で取得し直す。
  取得は発行者ごとに 1 分に 5 回まで。失敗すれば拒む
- 発行したトークンの認証情報は結び付けで、検証のたびに結び付けと発行者が使えることを確かめる。結び付けの削除・発行者の停止と削除・
  無効化は次の要求から効く。amr は `workload_identity`

### 5.14 OpenID4VCI の発行者

フィーチャー `openid4vci`（既定オフ。ADR 0119）。realm の issuer が OpenID for Verifiable Credential Issuance 1.0 の Credential Issuer になり、
認可サーバーも同じ（OIDC Provider の token エンドポイント）。発行するのは SD-JWT VC（`dc+sd-jwt`）だけで、mdoc は後続。

- 資格情報の定義は管理 API（`/v1/admin/vci/credential-configurations`、`clients:manage`）で realm ごとに置く。クレームはプロフィール
  （`user_id`・`email`・`email_verified`・`attribute:<key>`）か定数から作り、クレームごとに選択的に開示するか（既定は開示する）と必須を決める。
  SD-JWT VC で開示してはならない名前（`iss`・`cnf`・`status` など）は置けない。メタデータは `/.well-known/openid-credential-issuer`
- Pre-Authorized Code Flow：本人が直近の本人確認のあと `/v1/me/verifiable-credentials/offers` で申し出（値と参照の URI。QR にできる）を作る。
  コードは 10 分・1 回だけで、作ったセッションの系列に結び付く。`tx_code`（6 桁）は求めたときか定義の必須のとき。5 回誤れば申し出を消す。
  引き換えた `vci_` のアクセストークンは EphemeralStore に封をして置き、ウォレットの認証は受けない
- Authorization Code Flow：定義の `scope` を既存の認可要求で求める。定義のスコープを含む要求は `openid` 無しでも受け、そのときは ID トークンを出さない。
  アクセストークンは UserInfo と同じに確かめる（送信者制約を含む）。`authorization_details` は後続
- `c_nonce` は `/oauth2/vci/nonce` が封をした値（5 分）で、状態を持たずに出し、使ったら EphemeralStore の印で 2 度目を拒む。proof は `jwt` だけで、
  `typ`・`alg`（鍵の曲線と合うこと）・公開鍵の `jwk`・`aud`（issuer）・`iat`（5 分以内）・`nonce`・`iss`（クライアント ID と同じ）を確かめる
- 資格情報は realm の ES256 の鍵で署名し、`cnf.jwk` に holder の鍵、`status` に Token Status List の番号を入れる。発行者の公開鍵は
  `/.well-known/jwt-vc-issuer`。status list（`/oauth2/vci/status-list`、1 bit、realm に 1 つ）は番号を乱数で選び、失効で 1 にする
- 失効は本人・運営者の API と、アカウントの削除。発行の記録は期限で消える。停止は status に出さない（後続）
- 監査ログは `vci.configuration_*`・`vci.offer_created`・`vci.token_issued`・`vci.token_rejected`・`vci.credential_issued`・
  `vci.credential_rejected`・`vci.credential_revoked`。クレームの値は残さない
### 5.15 Shared Signals Framework（CAEP・RISC）

フィーチャー `ssf_transmitter`（前提は `resource_indicators` と `service_accounts`）と `ssf_receiver`。どちらも既定オフ（ADR 0118）。

- 送信側：`/.well-known/ssf-configuration` と、ストリーム・状態・対象・検証の API（SSF 1.0）。受信側はサービスアカウントの、`<issuer>/ssf` に
  向けたスコープ `ssf` のトークン（5.10）で呼ぶ。対象は確認済みのメールか自分の issuer の `iss_sub`（ユーザーの公開 ID）
- 監査ログを outbox にし（6.7 と同じ）、セッションの失効・認証情報の変化・AAL の変化・利用停止と有効期間の終わり・削除・端末の準拠状態を
  CAEP・RISC のイベントにして、realm の ES256 の鍵で署名した SET（RFC 8417）で送る。push（RFC 8935。公開のアドレスだけ、400 は飛ばし
  ほかは倍々で送り直す）と poll（RFC 8936。ack・setErrs、長いポーリングなし）。`jti` は送り直しても同じ
- 受信側：運営者が送信側（issuer・JWKS・aud・許す動作）を登録し、送信側は `POST /ssf/receiver/{id}` に Bearer の値を付けて push する。
  非対称の署名・`typ`・`iss`・`aud`・`iat`・`jti`（1 度だけ）を確かめ、許した動作（セッションの失効・パスワードの無効化・`security_risk` の
  停止・端末の準拠状態の記録・リスクの点数）だけを行う。初めて処理した SET を `ssf.signal_received` に残す（同じ jti の2度目は残さない）
- CAEP の `risk-level-change` は、許した送信側なら本人の終わっていないセッションの、登録の `risk_type` の点数にする（`risk_scores` で
  LOW・MEDIUM・HIGH を 0〜100 に直す。ADR 0147）。点数で何をするかは要件とロック（ADR 0084・0130）で決める
- 端末の準拠状態はユーザーと端末ごとの最新の値として置く入力で、ログインの判定にはまだ使わない

### 5.16 利用者の CLI

`iam-cli`（`cmd/iam-cli`、中身は `cli`。ADR 0151）。公開 API のログイン（4.1）と認可コードフロー（5.5）の利用者で、サーバーに専用の口は無い。

- 端末でのログイン（パスワード + TOTP・HOTP・SMS）はセッションを受け取り、サービスの API 向けのトークンは、そのセッションを Bearer で付けた
  認可要求（`prompt=none`、PKCE、公開クライアント、`http://127.0.0.1/callback`）で受け取る。ブラウザでのログインは loopback（RFC 8252）
- 登録した Org に入れなければ（`ip_allowlist` など。4.4）、別の Org に入らずに失敗にする
- パスワードとトークンは OS の保管庫に置く。ワンタイムコードの鍵は預からない

## 6. 監査ログとイベント出力

### 6.1 記録するもの

ログイン成否（失敗理由の種別を含む）、セッションの発行・入れ替え・失効、ログインの系列の終わり（期限切れを含む）、認証手段の追加・削除・無効化、警告、メールの確認、Org の切り替え、Membership・Group・Role の変更、停止・有効期間、管理操作、フィーチャーの変更、鍵のローテーション、レートリミットの発動、リフレッシュトークンの再利用。

### 6.2 形式

イベント ID、時刻、種類、結果、主体、realm、Org、公開セッション ID、ログインの系列の ID、IP、User-Agent、リクエスト ID、trace-id、詳細。バージョン付きの契約（11.10）。

要求の trace-id（`trace_id`。W3C Trace Context。ADR 0140）は、サービスをまたいで 1 つの要求をたどるためのもの。管理 API は呼び出し元の `traceparent` を引き継ぎ、
公開 API は `server.accept_traceparent` のときだけ引き継ぐ（既定は新しく作る）。iam から外へのフック・Webhook・Back-Channel Logout にも付ける。
呼び出し元が自由に決められる値なので、判断には使わない。

ログインの系列の ID（`sid`）は、セッションの ID を入れ替えても変わらない（5.2）。`session.*` とトークンの発行ではそのセッションの系列、それ以外では操作した本人の系列で、認証・行動・ログアウトを 1 つの値でたどれる。別の系列についての操作では、操作した人の系列を `details.actor_sid` に置く。連携先と API は、イントロスペクションの `sid` を自分の記録に残すとつながる（ADR 0136）。

### 6.3 外部出力

- EventSink で出す（標準出力 JSON Lines / syslog RFC 5424 / OTLP / Webhook）。独自 JSON か OCSF を選べる
- outbox 経由（少なくとも1回。イベント ID で重複排除）
- 個人情報の出し方を出力先ごとに選ぶ：そのまま / 仮名化（既定）/ 出さない（ADR 0071）
- Storage の監査ログはハッシュチェーンにする。KeyStore に監査の鍵があれば HMAC-SHA-256 で作り、DB を書き換えられる人でも鍵が無ければ作り直せない。鍵付きの範囲は KeyStore の `audit_unkeyed_until` で決め、鍵なしに戻したレコードも改ざんとみなす（ADR 0086）

### 6.4 アプリケーションログ

監査ログとは別に出す。個人情報と秘密は出さず、相関にはリクエスト ID・trace-id と公開セッション ID を使う。

### 6.5 保持期間

- 監査ログはホスト先の保持期間（既定90日）を過ぎたら削除する。長期保管は SIEM に任せる
- チェーンは先頭から切り詰め、最後に消したハッシュをチェックポイントとして残し SIEM にも送る（`audit.truncated`。ADR 0072）
- 掃除は1時間ごと。期間は `realm.audit_retention`（既定90日）と `realm.ended_retention`（既定7日）
- その他のデータの保持期間は 9.6

### 6.6 照会

実装（ADR 0100）：

- 管理 API の `GET /v1/admin/audit-events`（期間・種類・種類の接頭辞・結果・主体・Org・対象・ログインの系列・trace-id・カーソル）、`GET /v1/admin/audit-events/{id}`、
  `POST /v1/admin/audit-events:verify`（seq の範囲。1 回で 10 万件まで。既定の realm だけ）。権限は `audit:read`、全文の復号は `audit:read_client_data`
- 照会はペイロードから導いた索引の列（ハッシュの対象外）で絞り、結果をペイロードで確かめ直す。対象は details の `*_id` の値で引く
- 公開 API の `GET /v1/me/orgs/{id}/audit-events`（フィーチャー `org_audit_log`。`org:audit.read`）。イベントの `org_id` がその Org のものだけを、
  IP・User-Agent・セッション ID・チェーンの位置を外して返す。主体の ID はその Org のメンバーとサービスアカウントだけ
- 読んだことは `audit.read`、検証は `audit.verified` として監査ログに残す。保持期間で消えたイベントは出ない

### 6.7 イベントの Webhook の購読

実装（ADR 0100）：

- フィーチャー `event_subscriptions`。管理 API の `/v1/admin/event-subscriptions`（`event_subscriptions:manage`）で realm ごとに 20 件まで登録する。
  種類（完全一致か接頭辞）で絞り、個人情報は `omit`（既定）か `pseudonymize`。形式は独自 JSON（6.3 の EventSink とは別に動く）
- 監査ログを outbox にし、購読ごとの位置から送る（少なくとも 1 回。イベント ID で重複を除く）。失敗は 10 秒から倍々（上限 1 時間）で送り直す
- 送り先は https で、実際につなぐアドレスが公開のアドレスに限る（転送に従わない、プロキシを使わない）。署名の鍵は作成と作り直しで 1 度だけ返し、
  購読ごとのデータ鍵で暗号化して置く。署名は EventSink の Webhook と同じ `X-IAM-Signature`
- テスト送信（1 分に 5 回まで）は監査ログに載らないイベントを 1 件送る

### 6.8 メトリクス

実装（ADR 0157）：

- `server.metrics_addr` を書いたときだけ、専用の待ち受けの `GET /metrics` に Prometheus の形式で出す（既定は集めない）。認証は無く、内部のネットワークだけに出す
- 要求（経路の型・結果・時間）、Storage のトランザクション（結果・順番待ち・時間・処理中の数）、EphemeralStore の操作、送信待ちの経過時間、定期の処理の最後の成功、
  確定した監査イベントの件数（種類と結果）、Go のランタイムと DB の接続のプール
- ラベルはコードで決まる値だけ。realm・Org・ユーザー・連携先の ID、IP、パスの中の値は載せない
- 集めるときに DB や Redis へ問い合わせない（障害の間も取れる）

## 7. ロードマップ

[roadmap.md](roadmap.md) を参照。

## 8. 未決事項

- 後回し：ログ基盤

## 9. 暗号

### 9.1 原則

- 自前の鍵で RSA を使わない。現行の最低ラインは ECC。例外は RS256 しか確かめない RP のためのフィーチャー `rs256`（既定オフ。9.3、ADR 0122）
- ECC も量子計算機で破られるため、耐量子性は ML-KEM / ML-DSA で確保する
- 鍵とアルゴリズムは `kid` で管理し、コード変更なしで切り替えられる

### 9.2 用途別

| 用途 | 方式 |
|---|---|
| TLS | 1.3 のみ。鍵交換 X25519MLKEM768、証明書 ECDSA P-256 |
| トークン署名 | ML-DSA-65 と ES256（9.3）。フィーチャー `rs256` なら RS256（RSA 3072）も |
| 保存データ | AES-256-GCM のエンベロープ暗号化 |
| 検索用インデックス | HMAC-SHA-256 |
| パスワード・リカバリーコード | argon2id |
| 不透明トークン類、メールのコード・マジックリンク | 256bit 乱数（コードは短い乱数）。DB には SHA-256 などのハッシュのみ |

### 9.3 トークン署名

- JWKS に ML-DSA-65（`kty: AKP`、RFC 9964）と ES256 を公開し、クライアントごとに選ぶ（`id_token_signed_response_alg`）。主要な RP が対応したら ES256 を廃止する
- 実装：zitadel/oidc の go-jose に `OpaqueSigner` で `crypto/mldsa` を差し込む。JWKS の AKP 出力は jwx で組み立てる（ADR 0038）
- RS256 はフィーチャー `rs256`（既定オフ。ADR 0122）。オンなら realm ごとに RSA 3072 の鍵を足し、JWKS（`kty: RSA`、`alg: RS256`）と
  Discovery に載せ、連携先ごとに `id_token_signed_response_alg: RS256` を選べる（ID トークンと Logout Token）。起動で警告をログに出す。
  オフなら RS256 を出さず、OIDC Discovery には厳密には適合しない（既知の差異）
- WS-Federation（5.8）の Assertion とメタデータは、同じ realm の ES256 の鍵で XML 署名する（ECDSA-SHA256、Exclusive C14N、署名の値は `r||s`）。鍵ごとの自己署名の証明書を `wsfed_certificates` に置いて同じものを出す。RSA しか読めない RP・SP には、フィーチャー `rs256` で
  `signing_alg: RS256` を選び、RS256 の鍵の RSA-SHA256 で署名する（メタデータには両方の鍵の証明書を載せる。ADR 0125）
- SAML の IdP（5.9）の Assertion・Response・LogoutResponse・メタデータも同じ鍵と形で署名し、証明書は `saml_idp_certificates` に置く。受け取った XML 署名の検証は、
  ECDSA の `r||s` の値も受ける（SAML の SP の側も同じ。ADR 0115）

### 9.4 外部の RSA

- OAuth プロバイダの ID トークン：トークンエンドポイントから TLS で直接受け取り、署名検証は TLS で代替する（OIDC Core 3.1.3.7）
- passkey：ES256 / EdDSA / RS256 を受け入れる（優先順もこの順）。RS256 は警告 `passkey_alg_rsa`。拒否は警告のアクション設定で行う。RS256 は ES256 / EdDSA の後から追加してもよい。ML-DSA の passkey は将来の候補
- passkey の attestation（フィーチャー `passkey_attestation`。ADR 0096）：登録で attestation を求め（`passkey.attestation.conveyance`。既定 `none`）、形式（packed・tpm・android-key・apple・fido-u2f）の署名は go-webauthn で、信頼の起点までの連なりは FIDO MDS3 の BLOB と設定の `trusted_authenticators` で確かめる。BLOB はポート `FIDOMetadataSource`（アダプタ `fido_mds`：`file` / `http`）から起動時とバックグラウンドで読み、署名を確かめてメモリに持つ。登録・ログインは外部を呼ばない
- 認証器のポリシー（許可・拒否の AAGUID、FIDO の認定レベルの下限、attestation の要否）は realm の段（`realm.passkey_policy` と realm の設定）と Org の段（ログインポリシーの `passkey`。4.4）に置き、両方を満たすこと。MDS の status report が望ましくない認証器は常に拒否する。外れたら登録は `409 passkey_not_allowed`、ログインと2要素目は署名を確かめた後に `403 passkey_not_allowed`、Org の段は `policy.passkey_authenticator`。どの条件かは監査ログにだけ残す（ADR 0022）。既存の passkey は `attested = false` で、AAGUID は自己申告として判定する

### 9.5 個人情報の暗号化

常に有効（フィーチャーにしない）。

| データ | 扱い |
|---|---|
| メールアドレス | 暗号化 + ブラインドインデックス（最小化モードではインデックスのみ） |
| 表示名（持つ場合）、TOTP シークレット、認証方式のプラグインのデータ（HOTP の種、SMS の電話番号、プッシュの端末の公開鍵と宛先など） | 暗号化 |
| IP アドレス | 暗号化。保持期間後は切り詰め |
| カスタム属性 | 定義ごとに指定 |
| `provider_subject` | 暗号化しない |

- 個人情報は**ユーザーごとのデータ鍵**で暗号化し、鍵を KeyStore のマスター鍵で包む。削除時は鍵を消す（crypto-shredding）
- 監査ログの IP と User-Agent は、切り詰めた値を平文で、全文を本人のデータ鍵と realm・日ごとの鍵で二重に暗号化して残す。保持期間の後は日ごとの鍵を消す（ADR 0063）
- ブラインドインデックスは暗号化と別の鍵。メールは小文字化のみで正規化。ドメイン部分にも別のインデックス
- KeyStore の鍵の組は、KMS の鍵で包んで置ける（`awskms`・`gcpkms`・`vault`。ADR 0155）。KMS を呼ぶのは起動と CLI のときだけで、ほどいた鍵はプロセスのメモリに置く。
  使う KMS の鍵は設定だけで決め、包んだファイルの中身では選ばない
- 鍵のローテーションは `key_id` で管理する（インデックスの鍵は全件再計算、その間は新旧両方で検索）
- 部分一致検索はできない。調査は復号できる CLI で行う。鍵を失うと復元できないため、バックアップ手順を運用文書（[operations.md](operations.md)）に含める

### 9.6 個人情報の最小化

- 既定で持たない：表示名・プロフィール（ホスト先が持つ）、`email_at_link`、OAuth の名前や写真
- メールの保持モード（realm で選ぶ）

| モード | 保存 | できないこと |
|---|---|---|
| `encrypted`（既定） | 暗号文 + インデックス | ― |
| `index_only` | インデックス（+ 任意で伏せ字） | 操作起点でない通知の宛先解決（外部が user_id から解決する）、アドレスの表示 |

- `realm.email_storage` で選ぶ。`index_only` に切り替えると、残っている暗号文は掃除で消す（ADR 0072）

| データ | 保持期間（既定） | 期間後 |
|---|---|---|
| 監査ログ | 90日 | 削除（6.5） |
| IP アドレス | 30日 | IPv4 /24、IPv6 /48 に切り詰め |
| User-Agent | 30日 | ブラウザと OS の大分類のみ |
| 失効・期限切れセッション | 7日 | 削除 |
| アクセス履歴（ADR 0132） | 90日 | 削除 |
| 配送済みの outbox・予約イベント | 7日 | 削除 |
| 無効化した認証情報 | 監査ログと同じ | 削除（passkey の拒否リストは残す。未実装） |

#### 9.6.1 規約の版と同意（ADR 0158）

フィーチャー `terms`（既定オフ）。規約・プライバシーポリシーなどの版を運営者が登録し、本人がどの版にいつ同意したかを記録する。

- 文面は持たず、文書と版の名前・題名・URL（https だけ）・効き始める時刻・任意の SHA-256 を持つ。版は変えられず、取り下げだけができる
- 今の版は文書ごとに、取り下げておらず効き始めているもののうち、いちばん新しいもの。本人は今の版にだけ同意でき、最初の記録が残る
- 同意していない人のログインは止めない。同意を条件にする連携先は `GET /v1/admin/users/{id}/terms`（`users:read`）を読む
- 監査ログは `terms.version_created`・`terms.version_retired`・`terms.accepted`。同意の記録はアカウントの消去で消え、統合では早いほうを残す

#### 9.6.2 本人のデータの書き出し（ADR 0160）

フィーチャー `data_export`（既定オフ）。本人が `POST /v1/me/data-export`（本人の画面では「データの書き出し」）で、自分の情報を 1 つの JSON
（`iam-data-export/1`）として受け取る。

- 直近の本人確認（`me:data_export`）を求め、人ごとに回数を限る（`rate_limit.per_account`）。監査ログは `user.data_exported`
- 中身は `GET /v1/me/…` の応答と同じもの（プロフィール・属性・認証手段・セッション・端末・Org・規約への同意・許した連携先・アクセス履歴など）と、
  本人への付与・所属する Org の Group・端末の準拠状態・普段の接続元・本人の操作の記録
- 秘密、ほかの人の情報、運営者の操作と停止の理由は入れない。書き出したものはサーバーに置かない

## 10. 認証の警告

全認証経路で共通の仕組みで警告を出す（ADR 0007）。

```
認証経路 ──Evidence──▶ 警告評価器（経路を知らないルール群）──▶ []Warning ──▶ アクション判定（ignore / warn / deny）
```

- 評価器は `Warning{code, severity, params}` の一覧を返す。ルールは経路を知らず、Evidence の項目だけを見る
- Evidence：`amr`、要素数、IP、User-Agent、TLS の鍵交換方式、passkey の `alg`、OAuth のメール確認状況など
- アクションは 2.8 の階層で決める。Org で `deny` ならログインは成功し、その Org に入れないだけ
- 評価のタイミング：ログイン（`sessions.warnings` に保存）、認証手段の登録・一覧表示、step-up、Org 切り替え
- 届け先：本人（コードで返しクライアントで多言語化）、監査ログ、RP（既定ではトークンに載せず、API で取得）

| コード | 内容 | 既定 |
|---|---|---|
| `passkey_alg_rsa` | RS256 の passkey | warn |
| `tls_no_pq_kex` | 耐量子でない TLS 鍵交換（Go が TLS を終端する場合のみ判定） | warn |
| `single_factor` | 1要素での認証 | ignore（MFA が普及したら warn を検討） |
| `oauth_email_unverified` | プロバイダ側でメール未確認 | warn |
| `password_breached` | 漏洩済みパスワード | warn |
| `recovered_via_email` | メールによる復旧の直後 | warn |
| `new_device` | 前に端末を持っていたユーザーの、知らない端末からのログイン（フィーチャー `device_recognition`。11.17）。`deny` にはできない | ignore |

## 11. フィーチャー

### 11.0 一覧

| フィーチャー | 既定 | 依存 | オフのとき |
|---|---|---|---|
| Org（11.13） | オン | ― | Org の概念を使わない。認可は realm 範囲 |
| 認証の警告（10章） | オン | ― | 評価器を通さない |
| リソース単位の権限（11.5） | オン | ― | Org・realm 単位の RBAC のみ |
| パスワード（4.1） | オフ | ― | パスワードでの登録・ログインなし。無効化は `authn_credentials` の方式 `password` が 0 件になって完了（ADR 0101） |
| Quota（11.14） | オフ | Org | 数えない・判定しない（無制限） |
| Org のログインポリシー（4.4） | オフ | Org | ポリシーの判定をしない |
| passkey の attestation（9.4） | オフ | ― | attestation を求めず、認証器のポリシーを判定しない |
| 複数 realm（11.1） | オフ | ― | realm は1つ固定。解決処理をしない |
| サービスアカウント（11.2） | オフ | ― | 機械向け認証なし（配信用は別。2.4） |
| Org 管理ユーザー・Org 専用 SSO（11.3） | オフ | Org | `owner_org_id` は常に NULL。ドメイン証明なし |
| Org 階層（11.4） | オフ | Org | 親をたどらない |
| Group のネスト（11.5） | オフ | ― | 展開は1段 |
| アカウント統合（11.6） | オフ | ― | 統合 API なし |
| カスタム属性（11.7） | オフ | ― | 属性の読み書きなし |
| フロー フック（11.8） | オフ | ― | フックを一切呼ばない |
| HOTP（4.1、ADR 0092） | オフ | ― | HOTP の登録・照合なし。無効化は認証情報が 0 件になって完了 |
| SMS・音声の OTP（4.1、ADR 0104） | オフ | ― | 番号の登録・コードの送信なし。オンなら `sms_sender` が要る（無ければ起動しない）。無効化は認証情報が 0 件になって完了 |
| プッシュの承認（4.1、ADR 0104） | オフ | ― | 端末の登録・プッシュなし。オンなら `push_sender` が要る（無ければ起動しない）。無効化は認証情報が 0 件になって完了 |
| X.509 のクライアント証明書（4.1、ADR 0103） | オフ | ― | 証明書の登録・ログインなし（設定の無い realm でも）。無効化は認証情報が 0 件になって完了 |
| OpenID4VP の検証者（4.1、ADR 0108） | オフ | ― | 提示の要求・方式のエンドポイントなし（設定の無い realm でも）。無効化は結び付け（認証情報）が 0 件になって完了 |
| OIDC のログアウト（5.6） | オフ | ― | `end_session_endpoint` と Front-Channel Logout なし（Back-Channel Logout は動く） |
| Token Exchange の委任（5.7） | オフ | ― | token-exchange の grant を受けない。交換のトークンは使えない |
| なりすまし（5.7） | オフ | Token Exchange | `requested_subject` を受けない。なりすましのトークンは使えない。依頼の API は 404 |
| acr・AAL と step-up（11.15） | オフ | ― | `acr` を出さず、`acr_values` を見ない。AAL で書く条件・ポリシーなし |
| Device Authorization Grant（11.16） | オフ | ― | device_authorization エンドポイントと承認の画面なし。Discovery に出さない |
| Org の監査ログ（6.6） | オフ | Org | Org の管理者は監査ログを読めない（運営者の照会は常にある） |
| イベントの Webhook の購読（6.7） | オフ | ― | 購読の API なし・配送しない（EventSink はそのまま） |
| SAML 2.0 の外部 IdP（11.3、ADR 0098） | オフ | ― | SAML の connection を使わない（Org 専用には Org 管理ユーザーも要る） |
| アカウント単位のロックアウト（11.17） | オフ | ― | 接続元とアカウントのレートリミットだけ。ロックの管理 API は 404 |
| 端末の記憶（11.17） | オフ | ― | 端末の Cookie を置かない。警告 `new_device` と通知 `new_device_login` なし。端末の API は 404 |
| ログインのリスクの点数（11.17） | オフ | 端末の記憶 | 組み込みのリスク `device`・`ip` を付けない（フックの点数はそのまま） |
| ボット対策（11.17） | オフ | ― | ログインの入口で人の確認を求めない |
| セッションの接続元の監視（11.17、ADR 0128） | オフ | ― | ログインの後のセッションの端末・接続元を比べない。監査ログ `session.anomaly_detected` と通知 `suspicious_session` なし。普段の接続元の一覧を作らず、一覧の API は 404 |
| LDAP / Active Directory（11.3、ADR 0102） | オフ | ― | LDAP の connection を使わない・同期しない（Org 専用には Org 管理ユーザーも要る） |
| Kerberos / SPNEGO（4.1、ADR 0107） | オフ | ― | Negotiate のログインと登録なし（設定の無い realm でも）。無効化は認証情報が 0 件になって完了 |
| 本人の Personal Access Token（11.18、ADR 0109） | オフ | ― | PAT の API は 404。`iampat_` のトークンはどの経路でも通らない。無効化でトークンと realm のポリシーを消す |
| WS-Federation（5.8、ADR 0110） | オフ | ― | `/wsfed` とメタデータは 404、RP の管理 API は `404 wsfed_disabled`。無効化は RP と署名の証明書を消して完了 |
| DPoP（5.11、ADR 0113） | オフ | ― | 証明を見ずに Bearer を出す（`dpop_bound_access_tokens` の連携先には出さない）。DPoP に結び付けたトークンは通らない。無効化で連携先の設定を外し、結び付けたトークンを消す |
| OAuth の mTLS（5.11、ADR 0113） | オフ | ― | mTLS の連携先の認証と証明書の結び付けなし。結び付けたトークンは通らない。無効化で連携先の照合の項目と設定を外し、結び付けたトークンを消す |
| CIBA（11.19、ADR 0114） | オフ | ― | backchannel authentication エンドポイントと本人の API は 404、CIBA の grant は `unsupported_grant_type`。Discovery に出さない。無効化は連携先の登録を外して完了 |
| SAML 2.0 の IdP（5.9、ADR 0115） | オフ | ― | `/saml/idp/*` は 404、SP の管理 API は `404 saml_idp_disabled`。無効化は SP の登録と署名の証明書を消して完了 |
| PAR（5.10、ADR 0112） | オフ | ― | `/oauth2/par` は 404、`request_uri` は `request_uri_not_supported`、PAR の必須は効かず新しく置けない。無効化で連携先と realm の必須を外して完了 |
| 自前の API に向けたトークン（5.10、ADR 0112） | オフ | ― | `resource` を authorize では見ず、`/v1/admin/token` では `invalid_target`。リソースの管理 API は `404 resource_indicators_disabled`、発行済みのトークンは使えない。無効化でリソースの登録を消して完了 |
| API キーのイントロスペクション（5.1、ADR 0120） | オフ | サービスアカウント | API キーのイントロスペクションは `active: false`。持つデータは無い |
| JWT のアクセストークン（5.1、ADR 0123） | オフ | ― | 連携先に `jwt_access_tokens` を新しく置けず、JWT の形のアクセストークンはどこでも通らない。無効化で連携先の設定を外して完了 |
| 標準クレーム（5.1、11.7、ADR 0127） | オフ | カスタム属性 | 定義に `claim` を置けず、`profile`・`phone`・`address` のスコープでは何も載せない。Discovery に出さない。無効化で定義の `claim` を外して完了（属性と値は残る） |
| `offline_access`（5.1、ADR 0126） | オフ | ― | 連携先に `offline_access` を新しく置けず、スコープを求めてもふつうの認可。Discovery に出さず、本人の API は 404。残った Offline の認可は使えない。無効化で連携先の設定を外し、Offline の認可を消して完了 |
| `form_post` の応答（5.1、ADR 0124） | オフ | ― | `response_mode=form_post` を受けず `query` で返し、`/oauth2/authorize/form_post` は 404。Discovery に出さない。持つデータは無い |
| RS256 の ID トークン（9.3、ADR 0122） | オフ | ― | RS256 の鍵を作らず、JWKS・Discovery に出さない。連携先・SAML の SP・WS-Federation の RP とローテーションで `RS256` を選べない。無効化で連携先・SP・RP を ES256 に戻し、RS256 の鍵を退役させて完了（`oidc.retired_key_ttl` の間 JWKS に残る） |
| FAPI 2.0 Security Profile（5.12、ADR 0117） | オフ | ― | 連携先と realm の `fapi2_security_profile` を新しく置けず、realm の設定は効かない（連携先の設定は外れるまで強いる）。前提の `par` と `dpop` か `mtls_client_auth` は登録で確かめる。無効化で連携先と realm の設定を外して完了 |
| Workload Identity Federation（5.13、ADR 0116） | オフ | サービスアカウント | `/v1/admin/token` の交換は `unsupported_grant_type`、管理 API は `404 workload_identity_disabled`。結び付けで発行したトークンは通らない。無効化で発行者・結び付け・発行したトークンを消して完了 |
| OpenID4VCI の発行者（5.14、ADR 0119） | オフ | ― | 発行者のメタデータ・nonce・credential・申し出・status list は 404、Pre-Authorized Code の grant は `unsupported_grant_type`、定義のスコープは認可要求で選べない。管理 API は `404 openid4vci_disabled`。無効化は定義と発行の記録を消して完了（status list も出なくなる） |
| SSF の送信側（5.15、ADR 0118） | オフ | ― | `/.well-known/ssf-configuration` と `/ssf/*` の送信側の API は 404、ストリームの管理 API は `404 ssf_transmitter_disabled`。SET を送らない。無効化でストリーム（対象・poll の待ち・Authorization の鍵）を消して完了 |
| SSF の受信側（5.15、ADR 0118） | オフ | ― | `/ssf/receiver/*` は 404、送信側の管理 API は `404 ssf_receiver_disabled`。無効化で送信側の登録と端末の準拠状態を消して完了 |
| SCIM のサーバー（11.3、ADR 0137） | オフ | Org、Org 管理ユーザー、サービスアカウント | `/scim/v2` は 404。無効化で対応（`externalId` を含む）を消して完了。ユーザー・Group・SCIM による停止は残る |
| アクセスの棚卸し（4.11、ADR 0139） | オフ | Org | `/v1/me/orgs/{id}/access-reviews` は 404。期限が来ても付与に触れない。無効化で棚卸しの記録を消して完了。付与・所属・監査ログは残る |
| Org の管理者によるサービスアカウントの管理（11.2、ADR 0141） | オフ | Org、サービスアカウント | `/v1/me/orgs/{id}/service-accounts` と `service-account-resources` は 404。持つデータは無い。作ったサービスアカウントは残り、運営者が管理 API で扱う |
| 規約の版と同意の記録（9.6.1、ADR 0158） | オフ | ― | `/v1/me/terms` は 404、管理 API は `404 terms_disabled`。無効化で版と同意の記録を消して完了（監査ログは残る） |
| 本人のデータの書き出し（9.6.2、ADR 0160） | オフ | ― | `POST /v1/me/data-export` は 404。持つデータは無い |
| 課金のプラン・利用権・シート（11.20、ADR 0131） | オフ | Org | プラン・利用権・シートの管理と判定なし。entitlements の Storage を開かない。オンなら `entitlements.storage`（省略すると `storage` と同じ DB の `entitlements_` の表）を開き、開けなければ起動しない。無効化でデータは消さない（表は IAM の Storage の外で、再び有効にすれば戻る） |
| 利用者の取り込み（11.21、ADR 0154） | オフ | パスワード | `/v1/admin/users:import` は `404 user_import_disabled`、`iam users import` は失敗する。持つデータは無い。取り込んだパスワードは止めた後も使える |

### 11.1 複数 realm

互いに独立したユーザー集合を1インスタンスで持つ。realm はホスト名かパス（`/realms/{slug}/…`）で決める。

実装（ADR 0083）：

- フィーチャー `multi_realm`。1つの App のまま、入口でホスト名かパスから realm を決め、realm ごとのサービスの組（設定・issuer・
  passkey の RP・Cookie の名前）に渡す。どちらにも当たらなければ既定の realm（設定ファイルの `realm`。root で動く）
- realm は既定の realm の管理 API の `/v1/admin/realms`（権限 `realms:manage`）で実行中に作り・変える。最初の運営者は
  `…/operators` か `iam operator create -realm <slug>` で作る
- realm ごとの設定（タイムゾーン・`verified_via`・`org_creation`・削除の猶予・`email_storage`・`quota_count`）は realm に置き、
  設定ファイルの値を既定にする。接続・キャッシュ・outbox の送出・予約の処理・保持期間の掃除は全 realm で共有する
- ホスト名で指す realm は issuer と passkey の RP がそのホスト名。パスで指す realm は issuer が `<public_url>/realms/{slug}` で、
  Cookie の名前に `.{slug}` を付ける

### 11.2 サービスアカウント

Org に属する機械の主体。ロール付与・Group 所属はユーザーと同じ principal として扱う。認証は client credentials（`client_secret` / `private_key_jwt`。鍵は ES256 / EdDSA / ML-DSA）と API キー。

実装（ADR 0074）：

- 管理 API の `/v1/admin/service-accounts` で作る（権限 `service_accounts:manage`）。realm か Org（`org_id`）に属し、有効期間・停止（4.7）・論理削除を持つ。Org が削除・停止・有効期間の外なら使えない
- `POST /v1/admin/token`（管理 API）が client credentials で不透明なアクセストークン（`sat_…`、既定 10 分）を発行する。検証のたびに状態を確かめるので、停止・削除・認証情報の無効化は次の要求から効く
- `resource`（と `scope`）を付ければ、管理 API ではなく登録した自前の API に向けたトークンになる（フィーチャー `resource_indicators`。5.10、ADR 0112）
- 外部の基盤の JWT を RFC 8693 で同じエンドポイントでアクセストークンに替えられる（フィーチャー `workload_identity`。5.13、ADR 0116）
- 公開の `/oauth2/token` でも、サービスアカウントの client credentials（client_id が `sva_…`）を受ける（フィーチャー `public_client_credentials`。ADR 0146）。
  `resource` は必須で、出すのは登録したリソースに向けたトークンだけ（管理 API 向けは出さない）。接続元ごとのレートリミットと応答時間の下限はログインの設定を使い、
  動いているときだけ Discovery の `grant_types_supported` に `client_credentials` を載せる
- 配信用（2.4）は `iam service-account create` で作る。フィーチャーがオフでも作れ、認証できるのは配信用だけ
- Org の管理者は公開 API の `/v1/me/orgs/{id}/service-accounts` で、自分の Org のものを扱える（フィーチャー `org_service_accounts`。権限 `org:service_accounts` と
  直近の本人確認、数の上限は `service_accounts.max_per_org`。ADR 0141）。`resource` に指定できるのは、名前で許したものと、運営者が `org_service_accounts` で開いたリソースだけ
- 認証情報・停止・削除を扱えるのは、対象に置いてある権限をすべて持つ人だけ。対象が停止中や有効期間の外でも同じ（ADR 0141）

### 11.3 Org 管理ユーザーと Org 専用 SSO

- 個人ユーザーは本人が所有し、Org は所属から外すことしかできない。Org 管理ユーザーは Org が所有し、停止・削除・ログイン方法の強制ができる
- Org は DNS の TXT 等でドメインの所有を証明する（`org_domains`）。証明済みドメインで登録した人を管理ユーザーにできる。既存の個人ユーザーの切り替えには本人の同意が要る
- Org 専用 SSO は `connections.owner_org_id` で表す

実装（ADR 0075）：

- フィーチャー `org_managed_users`。Org の owner が公開 API の `/v1/me/orgs/{id}/domains` でドメインを登録し、`_iam-challenge.<domain>` に TXT `iam-domain-verification=<token>` を置いて `:verify` で証明する
- 証明済みのドメインは realm で1つの Org だけが持てる（`domain_taken`）。DNS はトランザクションの外で引く
- 証明済みのドメインは `org_domains.recheck`（既定 1 日）ごとに TXT を確かめ直し、`org_domains.grace`（既定 7 日）の間ずっと無ければ証明を外す（ADR 0087）
- 管理ユーザーは `users.managed_org_id`（ADR 0076）。Org の owner が求め（`:request-management`）、本人が受け入れる（`:accept-management`）。対象は、この Org で使う確認済みのメールが証明済みドメインのメンバー。管理ユーザーはその Org を抜けられず、自分でアカウントを消せない。Org が手放す・除名・削除すると個人ユーザーに戻る
- 招待の `managed` で、新しく登録した人を最初から管理ユーザーにする。管理ユーザーは管理する Org に入れなければログインできず（停止・ログインポリシー）、Org の owner がアカウントを消せる
- Org 専用 SSO（ADR 0077）：Org の owner が `/v1/me/orgs/{id}/connections` で OIDC の connection を登録する。その Org の管理ユーザーだけがログインでき、未登録なら証明済みドメインのアドレスで管理ユーザーとして作る。戻り先は固定、トークンエンドポイントは公開のアドレスに限る。ログインポリシー `require_sso`（最初の connection を置いた Org では、SSO のログインが通り active なメンバー全員が SSO で入れると確かめられた時点で自動でオンにする。Org がオフにしたら戻さない。ADR 0153）、`/v1/login/sso:discover` でドメインから探す
- SAML 2.0（ADR 0098）：フィーチャー `saml`。Org の owner は `/v1/me/orgs/{id}/connections:saml`、運営者は `/v1/admin/connections:saml` で、IdP のメタデータ（XML か URL）から connection を登録する。iam は SP になり、AuthnRequest（HTTP-Redirect、署名は任意）を送り、ACS（`/login/saml/acs`、HTTP-POST）で受けた応答をホスト型の画面が `/v1/login/saml:complete` に渡す。署名を確かめた Assertion だけを受け（SHA-256 以上、暗号化された Assertion は受けない）、応答は始めたフローに結び付けて 1 回だけ受ける。外部 ID は NameID。ログイン・登録・連携の扱いは OIDC の connection と同じ。Single Logout は後続
- LDAP / Active Directory（ADR 0102）：フィーチャー `ldap`。Org の owner は `/v1/me/orgs/{id}/connections:ldap`、運営者は `/v1/admin/connections:ldap` で、ディレクトリ（`ldaps://` か StartTLS 必須。CA と SPKI のピン）、サービスアカウント（パスワードは封をして置く）、検索の基点と絞り込み、属性の対応を登録する。`/v1/login/ldap/{connection}:login` は、サービスアカウントでエスケープした名前の項目をちょうど 1 件探し、その DN と本人のパスワードで bind する（空のパスワードは送らない）。外部 ID は `entryUUID`（AD は `objectGUID`）、amr は `pwd`。ログイン・登録・連携の扱いは OIDC の connection と同じ。同期（任意）は root が間隔ごとに全件をページングで読み、消えた・無効の人を利用停止にし（大量の停止は安全装置で止める）、`memberOf` から Group とメンバーをそろえる（同期が作った Group だけ）
- SCIM 2.0（ADR 0137）：フィーチャー `scim`。Org の人事システムが、その Org のサービスアカウント（権限 `org:provision`。Group の操作は `org:groups` も）で `/scim/v2` を呼び、入社（証明済みドメインのアドレスで管理ユーザーを作る）、異動（Group の所属）、退職・休職（`active: false` は Membership の停止、`DELETE` は除名）を反映する。扱う Org はサービスアカウントの Org だけで、見えるのは SCIM で作った（引き取った）ものだけ。氏名などの属性は保存しない

### 11.4 Org 階層

親 Org のロールを子に効かせる。祖先一覧は書き込み時に計算する（持ち方はアダプタが決める）。深さに上限。

実装（ADR 0078）：フィーチャー `org_hierarchy`。運営者が `POST /v1/admin/orgs/{id}:set-parent` で親を設定する（根を含めて 5 段まで、循環は不可）。Org の範囲の判定で、祖先の Org の付与と org_role が、祖先の使える所属を持つ間だけ効く（判定の Org が使えるとき）。Org に入るには、その Org の所属が要る。SQL のアダプタは閉包テーブルで祖先を持つ。

### 11.5 認可の粒度

- `role_bindings` の `resource_type / resource_id` でリソース単位のロールにする
- Group のネストは推移閉包を書き込み時に計算する。深さの上限と循環の禁止
- 判定結果は短期キャッシュし、関係する変更で無効化する

Group のネストの実装（ADR 0079）：フィーチャー `nested_groups`。Group の所属に、同じ範囲（realm か同じ Org）の Group を入れられる（`principal_type: group`）。入れた Group の所属に、含む Group の付与が効く。入れ子は 5 段まで、循環は不可。含む Group の一覧は管理の操作が計算し、閉包テーブル（最も長い経路の段数）に置く。判定は1回の問い合わせで、所属する Group とそれを含む Group の付与を集める。

### 11.6 アカウント統合

A にログインした状態で B の所有を証明すると、B のメール・外部 ID・passkey・Membership・ロール・個人 Org のデータを A に移す（Org 管理ユーザーが絡む場合はその Org の許可が必要）。B は `status = merged`、`merged_into = A` になり、セッションとトークンを失効する。`sub` が変わるため `user.merged` イベントを出す。取り消し不可。

実装（ADR 0082）：フィーチャー `account_merge`。B でログインして発行した1回限りの統合トークンを、A でログインして使う（どちらも直近の本人確認が要る）。メールと passkey は同じ ID のまま移し、外部 ID・ロールの付与・Group の所属は付け直す。TOTP・パスワード・属性の値は A に無いものだけ移す（TOTP とパスワードは汎用の認証情報として同じ ID で移し、A にあれば B のものを無効化する。ADR 0101）。認証方式のプラグインの認証情報（ADR 0092）は、A のデータ鍵で暗号化し直してすべて移す。B の個人 Org は残し、A を owner にした新しい共有 Org に中身（ロールの付与を除く）を移す。Org 管理ユーザーの統合は未実装（`409 managed_user`）。

### 11.7 カスタム属性

realm ごとに型・検証・本人による編集可否・トークンへの掲載・暗号化の有無を定義する。保存方法はアダプタが決める。

実装（ADR 0080）：フィーチャー `custom_attributes`。運営者が管理 API（`/v1/admin/attributes`、権限 `attributes:manage`）で定義する。型は `string`・`integer`・`boolean`・`enum`、realm に 50 まで。型と暗号化の有無は後から変えない。値は管理 API（`attributes:read`・`attributes:write`）と、本人の `/v1/me/attributes`（編集できる属性だけ書ける）で扱う。暗号化する属性はユーザーのデータ鍵で暗号化する。`in_token` の属性は、スコープ `attributes` の ID トークン・UserInfo の `attributes` クレームに載せる。フィーチャー `standard_claims`（ADR 0127）なら、定義の `claim` で OIDC の標準クレーム（`name`・`locale`・`phone_number`・`address.postal_code` など）に対応付け、`profile`・`phone`・`address` のスコープで載せる（1 つのクレームは realm で 1 つの属性にだけ）。

### 11.8 フロー フック

| フック | タイミング |
|---|---|
| `pre_registration` | ユーザー作成の直前（許可リスト、招待制、bot 対策の判定。要否は 2.8） |
| `post_authentication` | 認証後・セッション作成前（10章の警告評価もここで動く） |
| `pre_membership_end` | 退会の直前（一時的な保留のみ） |
| `pre_token` | トークン発行の直前（クレーム追加） |
| 非同期イベント | 各操作の後（EventSink 経由で外部と同期） |

Go インターフェースか Webhook で実装する。タイムアウト必須、失敗時の fail-closed / fail-open はフックごとに設定する。ホットパスには置かない。

実装（ADR 0081）：フィーチャー `flow_hooks`。設定の `hooks` に名前ごとに、Webhook（`url`・`secret_env`。署名は通知の Webhook と同じ形）か、組み込む側の Go の実装を置く。タイムアウトは既定 2 秒・上限 5 秒、失敗は既定で止める（`fail_open` で通す）。止めれば 403 と `hook_denied.<hook>`（`pre_membership_end` は 409 `membership_end_held`、`pre_token` は `invalid_grant`）。`pre_token` は IAM が決めるクレームを上書きできない。フックは操作のトランザクションの中で呼ぶ。非同期のイベントは EventSink で受け取る。

### 11.9 （2.8 に統合）

### 11.10 公開する契約

公開 API、Webhook のペイロード（Notifier・フック・イベント）、トークンのクレーム、Go ライブラリのポートにバージョンを付ける。版の付け方と、v0 のあいだに約束するものは [VERSIONING.md](../VERSIONING.md)。OpenAPI の定義と、`api/contracts.txt` の一覧（Webhook の本文の項目、イベントの種類、クレーム、設定、フィーチャー、コマンド）を壊す変更は CI が見つける。

### 11.11 ビルド時の選択

```yaml
# build.yaml
features: [resource_scoped_authz, warnings]
adapters: { storage: [postgres], ephemeral: [redis], notifier: [webhook], keystore: [file] }
```

- フィーチャーとアダプタは自己登録するパッケージ。`iam build` が選んだものだけを import してビルドする（build tag は使わない）
- 公式イメージは「全部入り」と「最小構成」。依存関係はビルド時に検査する
- **扱えないデータが DB にあれば起動を拒否し、判定中に未知のデータに出会えば拒否する（fail-closed）**
- スキーマはフィーチャーの有無で変えない
- 効果は攻撃面・依存・サイズの削減（レイテンシは起動時の組み立てで既にゼロ）
- 実装：フィーチャーは `features/<name>` の import で登録する。`iam build` は build.yaml から作った `cmd/iam/imports.go` を `go build -overlay` で差し替える（ADR 0073）

### 11.12 構成変更の保証

- 追加：バイナリを全台に配ってから有効化。削除：無効化してデータを片付けてからバイナリを配る
- 台帳（`installed_features`）とバイナリに埋め込んだ構成を起動時に突き合わせる

| 台帳 | バイナリ | 起動 |
|---|---|---|
| 記録あり | 含まない | 拒否 |
| 記録なし | 含む | 起動（無効のまま） |
| active | データ形式が古い / 新しすぎる | 拒否 |

- 動くのは「含まれる」「設定で有効」「台帳で active」が揃ったときだけ
- バイナリは自分の構成を埋め込む（`iam version --manifest`）
- 状態は CLI（または管理 API）で明示的に進める：enable → enabling（冪等な準備処理）→ active → disable → disabling（書き込み停止、データ 0 件で完了）
- `iam features plan -build build.yaml` で事前に差分と影響を表示する
- `iam features disable [-purge]`：依存するものが台帳にあれば拒否。データ（パスワード、Quota の付与、ログインポリシー、認証器のポリシー（realm の設定と Org のログインポリシーの `passkey`）、共有 Org）が 0 件になれば台帳から消す。共有 Org は管理 API で削除し、個人 Org は残す（ADR 0073）
- 本体の更新と構成の変更は別のデプロイで行うことを推奨する
- データ形式は前進のみで移行する。互換性の保証は「1つ前のバージョンのバイナリが同じデータで動く」こと

### 11.13 Org と個人 Org

- オフ：Org の決定をせず、トークンに `org_id` を含めず、認可は realm 範囲
- オン：ユーザー作成と同じトランザクションで個人 Org（`kind = personal`）と Membership を作る
- 個人 Org はメンバーが本人のみ、招待不可、ユーザーと一緒に削除。Org 管理ユーザーにも作る（ポリシーで利用を禁止できる）
- 後からオンにする場合は、準備処理で既存ユーザーに個人 Org を作る。既存の realm 範囲のロール付与・Group は realm 範囲のまま残る

### 11.14 Quota

上限は期間つきの付与の合算で求める（`quota_key`：まず `members`）。

| 種類 | 意味 |
|---|---|
| `base` | 基本の上限。同時に有効なのは1つ（新しい方が優先） |
| `addon` | 足し算 |
| `override` | 有効な間は base と addon を無視 |

```
時刻 t の上限 = override があればその値、なければ base + Σ addon。付与が無ければ無制限
```

- 外部の課金システムとは直接連携しない。ホスト先が管理 API で登録し、`external_ref` で冪等に上書きする。`source` で手動の付与を守る
- 数えるもの（realm の `quota_count` で設定）：active（必ず）、招待中・将来有効・停止中（既定は数える）。個人 Org には適用しない（ADR 0070）
- **判定**：追加・招待・有効期間の変更・付与の削除や短縮のときに行い、足りなければエラーで拒否する（待機列は持たない）
  - 新しいメンバーの有効期間の**すべての時点**で「その時点の人数 + 1 ≤ 上限」を満たすこと（区切りの時刻だけを調べる）。期間が重ならない人同士は枠を共有できる
  - 件数の確認と追加は同じトランザクションで行う。エラーには不足する期間と人数を含める
  - 付与の削除・短縮で既存の予約が成り立たなくなる場合は、その操作を拒否する
- IAM が拒否できない経路で上限を下回った場合：既存メンバーは外さず、新規を止めて `org.quota.exceeded` を出す
- ホットパスでは判定しない

### 11.15 acr・AAL と step-up

認証の強さを NIST SP 800-63B の AAL で表し、OIDC の `acr` と RFC 9470 の step-up で外に伝える。ポリシーと条件を強さで書ける。

実装（ADR 0093）：フィーチャー `acr`。

- AAL はセッションの `amr` から求める（`shared/acr` の対応表。認証方式が強さを宣言するようになれば置き換える。ADR 0090）。
  AAL2 は分類の違う 2 要素以上で所持を含むこと（パスワードと TOTP、本人確認つきの passkey）。メールのコードは amr が `otp` で
  TOTP と区別できないので、メールのコードと TOTP は AAL1。passkey は attestation を確かめないので AAL3 に数えない
- `acr` の値は `urn:iam:aal1`〜`urn:iam:aal3` と、IANA に登録された `phr`・`phrh`。届かないものは `0`。Discovery の
  `acr_values_supported` は対応表で届く値
- authorize の `acr_values` と `claims` の `id_token.acr` を受け、今のセッションが満たさなければログイン画面へ回す（step-up）。
  ログインし直しても満たさなければ `unmet_authentication_requirements`。決めた `acr` は認可に持ち、ID トークン・UserInfo・
  イントロスペクションに載せる
- イントロスペクションは、強さを大小で比べられる `aal`（0〜3）も返す（ユーザーのトークンだけ。ADR 0165）。サービスはこれで操作ごとの下限を確かめる
- 条件の言語の `aal_at_least`（理由 `condition.aal`）と、Org のログインポリシーの `min_aal`（理由 `policy.min_aal`）
- 判定の API は `unmet` と一緒に `step_up`（`acr_values`・`max_age`）を返す。公開 API の本人の重要な操作の 401 には
  `WWW-Authenticate: Bearer error="insufficient_user_authentication"` を足す（本文は変えない）

### 11.16 Device Authorization Grant

入力の限られた端末（テレビ・CLI など）が、OAuth 2.0 Device Authorization Grant（RFC 8628）でログインを任せる。

実装（ADR 0095）：

- フィーチャー `device_flow`。管理 API の連携先で `device_authorization_grant` を許したものだけが使える（戻り先は無くてよい）
- `POST /oauth2/device_authorization` が device_code（256 bit）と user_code（子音 8 桁、`XXXX-XXXX`）を返す。期限は
  `oidc.device_code_ttl`（既定 10 分）、間隔は `oidc.device_poll_interval`（既定 5 秒）
- 本人は `/oauth2/device`（ホスト型の画面）でログインし、user_code を入れ、連携先の名前とスコープを見て許可か拒否を選ぶ。
  照合は本人と接続元ごとに数える
- 端末は token エンドポイントを `urn:ietf:params:oauth:grant-type:device_code` でポーリングする（`authorization_pending`・
  `slow_down`・`access_denied`・`expired_token`）。承認の後は認可コードフローと同じトークン（ログインの系列に結び付く。5.2）
- 途中の状態は EphemeralStore に置く（認可コードと同じ。複数インスタンスでは共有できるものが要る）

### 11.17 ログインの守り

接続元を変えた総当たり、知らない端末・場所からのログイン、ボットに備える。4 つのフィーチャーに分け、どれも既定オフ。

実装（ADR 0105）：

- `account_lockout`：ログイン ID で本人を決める1要素目（パスワードなど）の失敗はメールアドレスのブラインドインデックスごと、
  2要素目の失敗はユーザーごとに、接続元を問わず数える（認証方式のコアのサービスで数え、方式専用のパスと汎用のパスで同じ）。`delay_after` 回からは待ち時間（倍々で `max_delay` まで）、`threshold` 回でロック（続けてロックされるたびに倍で
  `max_lock_duration` まで）。待ち時間とロックの間は正しいパスワードも照合せずに `429 rate_limited`（`Retry-After`）。
  無いアドレスも同じに数えて同じ応答にする。状態は EphemeralStore。ロックは `account.locked`（アカウントがあるときだけ）、
  運営者の `GET /v1/admin/users/{id}/lockout` と `POST /v1/admin/users/{id}:unlock`（`credentials:revoke`）は `account.unlocked`
- `device_recognition`：制限の無いセッションの発行で、`__Host-iam_device`（HttpOnly・Secure・SameSite=None、256 bit の乱数）の
  端末を記録する（`authn_known_devices`。Cookie の値はブラインドインデックスで引き、User-Agent・場所は本人のデータ鍵で暗号化）。
  前に端末を持っていたユーザーの知らない端末なら警告 `new_device` と通知 `new_device_login`（ID だけ。2.4）。
  本人は `GET /v1/me/devices`・`DELETE /v1/me/devices/{id}`。AAL2 以上でログインした端末を「確かめた」端末にする
- `login_risk`：ログインの前の記録から、リスク `device`（確かめた端末 0・確かめていない端末・新しい端末）と `ip`（新しい ASN・
  新しい国・impossible travel）の点数を付け、フックの点数と種類ごとに大きい方をとる（ADR 0084、`session.risk_updated`）。
  step-up は条件で書く（例：`any(risk_at_most(device, low), aal_at_least(2))` は AAL2 を `acr_values` で求める。11.15）。
  場所はポート `GeoIP`（CSV のアダプタ `static`）
- `bot_protection`：ログインと復旧の入口で、`always` ならいつも、`suspicious` なら接続元の失敗（401・429）が続いた後に
  `IAM-Bot-Token` ヘッダーを求め、ポート `BotVerifier`（汎用の siteverify の HTTP、開発用）で確かめる。無いか通らなければ
  `403 bot_check_required`。確かめられないときも通さない
- `session_binding`（ADR 0128）：ログインの後のセッションの検証で、系列（`sid`）ごとに最初の要求の端末の Cookie・User-Agent の種類・
  国と ASN を起点に覚え、`device_changed`・`user_agent_changed`・`country_changed`・`asn_changed`・`network_flapping`
  （`window` の内に `max_networks` 以上のネットワーク。ネットワークは ASN か /24・/64）を見つける。状態は EphemeralStore で、
  変化のときだけ書く。いつも `session.anomaly_detected` に残し、兆候ごとに（既定は記録だけ）`risk`（系列のリスク `device`・`ip` を上げる）・
  `revoke`（系列を失効。理由 `session_anomaly`）・`notify`（通知 `suspicious_session`）を選ぶ。同じ ASN の中の変化・
  少し前のネットワークへの戻り・`ignore_networks` は数えない。あわせて、ユーザーが普段使う接続元の一覧（`authn_network_profiles`。
  CIDR〔/24・/64〕・ASN・国と、そこで使うブラウザの種類の回数。本人のデータ鍵で暗号化）を系列が新しいネットワークから使われるたびに
  育て、育った後は一覧に無いものを `unfamiliar_network`（CIDR も ASN も無い）・`unfamiliar_browser` にする。運営者は
  `GET /v1/admin/users/{id}/networks`（`users:read` と `audit:read_client_data`）
- `access_history`（ADR 0132）：本人に見せるアクセス履歴。監査ログを seq の順に後から読み、ログイン（`session.created`）・
  サービスの利用（`oidc.authorized`。接続元と端末は同じ系列のログインから写す）・運営者のなりすまし（`oidc.impersonated`。`proxy`）・
  兆候（`session.anomaly_detected`。`unusual`）を、切り詰めた接続元・ブラウザの大分類・地域と回線（GeoIP の `Region`・`ASNOrg`）・
  系列（`sid`）・端末の ID 付きで `authn_access_history` に作る（本人のデータ鍵で暗号化。元の seq で一意）。ログインの経路は待たず、
  読めなければ次の回に読み直す。本人は `GET /v1/me/access-history`。保持は `security.access_history.retention`（既定 90 日）
- `takeover_response`（ADR 0133）：本人が乗っ取りに気づいて止める。セッションに端末（`device_id`）と系列の始まり
  （`lineage_started_at`）を持たせ、`GET /v1/me/sessions` に系列・端末・User-Agent を出す。本人が自分より先に始まった系列を
  失効させるには、直近の認証（`me:sessions`）と、対象の系列が始まった時点で持っていた認証手段でのログインを求める
  （`403 older_credential_required`）。ただし `security.takeover.stale_after`（既定 3 日）使われていない系列は、直近の認証だけで
  失効させられる（報告には効かない）。自分より後に始まった系列はそのまま切れる。`POST /v1/me/sessions/{id}:report` は同じ確認の
  後に系列を切り、その端末をこのアカウントに限って締め出す（`security.takeover.block_ttl`、既定 90 日。ログインは本人確認の後に
  `403 device_blocked`）。本人はほかの端末から外すか、締め出された端末から前からのメールへのリンクで解く。運営者も外せる。
  `GET /v1/me/security-review?since=…` は報告した系列が始まってから足された認証情報・メール・外部 ID・PAT・offline access を
  並べ、`POST /v1/me/security-review:revert` で選んだものを同じ確認の後に取り消す
- `admin_console`（ADR 0144、0145）：運営者の画面。管理のリスナーの `/console/` で配る機密の OIDC クライアント（BFF。
  imohiyoko-go の `bff`）で、公開の issuer に認可コード + PKCE と `max_age`（`max_auth_age`）でログインし、管理 API に向けた
  トークン（`resource` は `<server.admin_console_url>/v1/admin`）を DPoP に結び付けて受ける。トークンはサーバーの側だけに置き、
  `/console/api/v1/admin/…` をプロセスの中で管理 API に通す。組み込みのクライアント `iam-admin-console` とそのリソースは設定から
  作り、管理 API では変えられない（`403 reserved`）。管理 API は、組み込みのクライアント・リソース・DPoP の証明がそろった
  アクセストークンだけを運営者として受け、`max_auth_age` は認可の `auth_time` で見る（足りなければ RFC 9470 の `WWW-Authenticate`）

### 11.18 本人の Personal Access Token

人が CLI やスクリプトから自分として API を呼ぶためのトークン。フィーチャー `personal_access_tokens`（既定オフ）。

実装（ADR 0109）：

- 形は `iampat_<トークン ID の 26 文字>_<秘密 43 文字><検査 6 文字>`（83 文字。秘密の走査の正規表現
  `iampat_[0-9A-HJKMNP-TV-Z]{26}_[0-9A-Za-z]{49}`）。秘密は約 256 bit で、DB には SHA-256 だけを持つ。作ったときに 1 回だけ返す。
  検査の文字（CRC32）が合わなければ DB を引かない
- スコープは権限の名前（1〜20 個）。判定の認証の文脈 `Scopes` が付与で許す操作を絞るだけで、本人の権限を超えない（`Holds` も同じ）
- 受け付けるのは、管理 API の Bearer（`amr: [pat]`。max_auth_age は見ない）、判定の API の `access_token`、イントロスペクション
  （`token_type: personal_access_token`。`client_id`・`aud` なし）。公開 API と UserInfo では受け付けない
- 使うたびにトークン・本人（作成からの停止も）・realm の今のポリシーを確かめる。`last_used_at` は 1 分ごとに書く
- realm のポリシー（`max_lifetime`・`allowed_scopes`・`require_expiry`）は表に持ち、`personal_access_tokens:manage` で変える。
  ホスト先の `personal_access_tokens.max_lifetime` を超えられない。ユーザーごとの数の上限は `max_per_user`
- 本人は `/v1/me/personal-access-tokens` で作る（直近の認証が要る）・一覧・取り消し。運営者は `credentials:revoke` で一覧・取り消し、
  侵害時の一括の無効化でも取り消す。消去で消し、統合で統合元のものを取り消す
- 監査ログ `personal_access_token.created`・`revoked`・`policy_updated`

### 11.19 CIBA

連携先の前に本人がいない・ブラウザに送れない場面（コールセンター・店頭の端末など）で、本人の手元の端末で承認させる
（OpenID Connect Client-Initiated Backchannel Authentication Core 1.0）。

実装（ADR 0114）：

- フィーチャー `ciba`。管理 API の連携先で `backchannel_token_delivery_mode`（`poll`・`ping`）を登録した機密の連携先だけが使える
  （戻り先は無くてよい。ping は `backchannel_client_notification_endpoint` が要る）。push モードは持たない
- `POST /oauth2/bc-authorize` が `auth_req_id`（256 bit）を返す。本人は `login_hint`（確認済みのメールアドレスかユーザーの公開 ID）か
  `id_token_hint`（この連携先に発行した ID トークン）で指す。`binding_message` は 64 文字まで。期限は `oidc.ciba_ttl`（既定 5 分、
  `requested_expiry` で短くできる）、間隔は `oidc.ciba_poll_interval`（既定 5 秒）
- 本人の承認：フィーチャー `push_auth` で端末を登録していれば、プッシュで連携先の名前と binding_message を送り（番号の照合はしない）、
  端末の署名で承認・拒否を受ける。承認は CIBA 用のセッション（`amr: [swk]`。ブラウザに渡さず、本人のセッションの一覧に出る）の系列に
  結び付く。ほかに本人の API（`/v1/me/backchannel-requests`）で、今のセッションの系列で承認・拒否できる。判断は要求ごとに 1 回だけ
- 連携先は token エンドポイントを `urn:openid:params:grant-type:ciba` でポーリングする（ping は通知を受けてから）。承認の後は
  認可コードフローと同じトークン。CIBA の grant は zitadel/oidc の `op.Server` の前で受ける
- 途中の状態は EphemeralStore に置く（Device Authorization Grant と同じ。複数インスタンスでは共有できるものが要る）

### 11.20 課金のプランと利用権

フィーチャー `entitlements`（既定オフ、Org に依存）。IAM の外の領域で、設計は ADR 0131。データは entitlements の Storage
（既定は IAM と同じ DB の `entitlements_` の表、`entitlements.storage` で別の DB）にあり、IAM の Storage と 1 つのトランザクションにしない。

- 管理 API（権限 `entitlements:manage`。`realm:owner` と `realm:billing`）：プランの登録（`/v1/admin/entitlement-plans`。`service` は
  権限のカタログの接頭辞）、Org への利用権の付与・一時停止・解除・終了・シート数の変更（`/v1/admin/entitlements`）、Org の利用権の
  一覧（`/v1/admin/orgs/{org_id}/entitlements`）、シートの割り当てと解除。フィーチャーがオフなら `404 entitlements_disabled`
- Org とユーザーは外部 ID（トークンの `org_id`・`sub` と同じ）で持つ。付けるときに IAM で Org を確かめて種類を写し、シートは
  Org の使えるメンバー（個人 Org は持ち主、共有 Org は active な Membership）にだけ割り当てる（`409 not_a_member`）
- 判定の API `POST /v1/admin/entitlements:check`（`org_id`・`user_id`・`feature`）は `allowed`、理由（`not_in_plan`・
  `payment_required`・`no_seat`）、使える利用権と数の上限を返す。呼び出し元は機能の接頭辞のカタログの `authz:check` か
  realm 全体の `authz:check` を持つこと（ADR 0121 と同じ）。所属は呼び出し元が IAM で確かめている前提で、プランとシートだけを見る
- IAM の出来事は監査ログ（全 realm で 1 本）を読み進めて受け取り、位置は entitlements の Storage（`entitlements_cursors`）に置く。
  初めて動くときは今の最後から読む。`org.created` で Org の種類を写し、`membership.ended` でその人のその Org のシートを空け
  （終了の理由 `membership_ended`）、`org.deleted` でその Org の利用権を終える。出来事は少なくとも 1 回届き、操作はどれも何度呼んでも同じ。
  アカウントの統合（`user.merged`）では、統合元が統合先に引き継いだ Org のシートを統合先に移す（統合元の割り当ての終了の理由
  `merged`。統合先が既にその利用権のシートを持っていれば移さず、1 つ空く）。統合元の個人 Org の利用権はそのまま（個人 Org は残る）
- 出来事の無い変化（有効期間 `valid_until` の終わりなど）は、1 時間ごとに外していないシートを全部見直して拾う。Org の
  Membership が使えなく（active で有効期間の中でなく）なった人のシートを空け（理由 `membership_ended`）、監査ログ
  `entitlement_seat.released`（主体は system の `entitlements`）に残す。停止中の人のシートは残す。統合されたユーザーのシートは
  見直しでは空けない（統合の出来事で統合先に移す）。判定の時刻はページごとに取り直す
- entitlements が自分で行った変更（期限での利用権の終了 `entitlement.ended`、見直しでのシートの解放 `entitlement_seat.released`）の
  監査ログは、変更と同じ entitlements のトランザクションで知らせ（`entitlements_notices`）を残し、IAM の監査ログに書けたら消す
  （2 つは別の Storage）。書けなければ残して次の回に送る。イベント ID は知らせの ID から決め、書く前に同じ ID のイベントを
  探すので、書いた後で消す前に止まっても二重に書かない
- 福利厚生の規則（`/v1/admin/orgs/{org_id}/benefit-rules`、`/v1/admin/benefit-rules/{rule_id}:end`）：共有 Org の使えるメンバー
  （active で有効期間の中の Membership。停止中の人も含む）ごとに、その人の個人 Org へプランの利用権（`source: benefit`、参照は規則の ID、
  負担はその Org）を作る。プランは個人 Org を対象にでき、シート制でないこと。作った時点のメンバーにはすぐ付け、招待の受け入れの
  出来事と 1 時間ごとの見直しで合わせる。所属の終わりの出来事では、その時刻に猶予（`grace_days`、既定 0）を足した時刻で終え、
  見直しで外れたと分かったときは今から猶予の後に終える。猶予の間に戻れば終わりの予定を外す。規則を終えれば規則の利用権を今終える
- 未払いは一時停止（理由 `unpaid`）で表し、`suspended_at` から連携先の日数（`unpaid_suspension`）が過ぎたら、その時刻で利用権を終える
  （監査ログ `entitlement.ended`、理由 `unpaid`、主体は system の `entitlements`）。停止の間に解除すれば数え直す。終わりの時刻を
  過ぎた利用権も状態を `ended` にする（理由 `expired`）。終えた利用権は `data_retained_until`（終わり＋連携先の `data_retention`）を返し、
  連携先はそれまでデータを残す。判定の API は `stale_if_error`（連携先の、落ちたときに写しを使ってよい秒数）を返す
- 日数は設定ファイルの `entitlements` に全体の値（`unpaid_suspension` 既定 7 日・`data_retention` 30 日・`stale_if_error` 24 時間）を置き、
  `entitlements.services.<service>` で連携先ごとに上書きする（引く順は連携先 → 全体 → 既定値）
- サービスアカウントは人のシートと別の枠で数える（ADR 0148）。プランの `machine_access`（`none` 既定・`all`・`assigned`）と
  `machine_features`（サービスアカウントが使える機能。`features` の一部）で開き方を決め、`assigned` ならシートの割り当てに
  `service_account_id`（その Org に属し、削除・停止されていないもの）を渡して枠を割り当てる。枠は無料枠と利用権の `machine_seats`
  （買い足した数。`:set-seats` で変える。0 にもできる）の和まで。無料枠はプランの `machine_included` → 連携先の
  `entitlements.services.<service>.machine_included` → 全体の `machine_included` → 既定 3 の順で引く。判定の API は `user_id` が
  `sva_` ならサービスアカウントとして判定し、機能を含むプランはあるがサービスアカウントに開いていなければ `not_for_service_accounts`。
  今までのプランは `none` で、`all_members` のプランでもサービスアカウントは通らない。1 時間ごとの見直しで、削除・停止されたか
  Org から外れたサービスアカウントの枠を空ける（理由 `service_account_ended`）
- 使った量での課金は iam では数えない。連携先は billing に使用量を報告し、判定の API は使用量を見ない（ADR 0159）
- 監査ログは entitlements の変更をコミットした後で IAM の Storage に書く（`entitlement_plan.created`・`entitlement.granted`・
  `entitlement.suspended`・`entitlement.resumed`・`entitlement.ended`・`entitlement.seats_changed`・`entitlement_seat.assigned`・
  `entitlement_seat.released`）。書けなければ 500 を返すが、変更は残る

### 11.21 利用者の取り込み

フィーチャー `user_import`（既定オフ、`password` に依存。ADR 0154）。他の認証基盤の利用者を、パスワードのハッシュごと登録する。

- 管理 API `POST /v1/admin/users:import`（権限 `users:import`、1 回 100 人まで）と CLI `iam users import`（Keycloak・Auth0 の書き出しと
  JSON Lines を読む）。1 人ずつ別に取り込み、結果を 1 人ずつ返す。手順は [operations.md](operations.md) 10 章
- 取り込むのは、前の基盤でメールの確認が済み、止められていない人だけ。既にいるユーザーには触れない
- ハッシュは bcrypt・argon2id・argon2i・PBKDF2・scrypt。元の形式は照合だけに使い、本人が初めてログインしたときに argon2id で作り直す

## 12. テスト

- **フィーチャーのテスト**：インメモリの参照実装に対して行う。CI の構成は全部入り・最小構成・最小構成 + 各フィーチャー1つ
- **DB のテスト**：Repository の契約テスト（公開パッケージ `storagetest`）を各アダプタに対して実 DB（コンテナ）で回す。各アダプタは別の Go モジュールで、CI は変更時と nightly。参照実装も同じ契約テストを通す
- 契約テストに必須：CRUD と検索、**一意性と並行性**（同時登録、リフレッシュトークンの同時使用、`sign_count`、Quota）、トランザクション、**realm の分離**（全メソッドで自動検査）、フィーチャーごとの契約
- そのほか：マイグレーション（1つ前から）、フィーチャーの有効化・無効化、アダプタごとのベンチマーク
- E2E：SQLite + インメモリ、PostgreSQL + Redis の2構成

## 13. セキュリティの保証

第三者のレビュー不足を、機械による検証・外部の基準・報告窓口で補う（ADR 0030）。

### 13.1 （13 章の冒頭に統合）

### 13.2 自前で書く範囲を減らす

- 暗号は Go 標準ライブラリのみ
- OIDC：zitadel/oidc（v3 で開始し v4 を追う）。自前で補うのは ML-DSA の署名と JWKS、Back-Channel Logout の送信、
  RP-Initiated Logout の画面と Front-Channel Logout
- JWT / JWK：lestrrat-go/jwx v4。WebAuthn：go-webauthn
- SAML（SP）：XML 署名の検証は russellhaering/goxmldsig、プロトコルの確認は `authn/saml` の薄い層（ADR 0098）
- LDAP：go-ldap/ldap/v3（ADR 0102）
- セキュリティ上重要なコード（トークン、セッション、連携・統合、認可判定、fail-closed 判定）はディレクトリを分けて明示する

### 13.3 適合試験

- OpenID Foundation の適合試験：`conformance/` で公式の試験を手元と CI（`.github/workflows/conformance.yml`）で動かす。対象は Basic OP、
  Form Post、Discovery、RP-Initiated / Back-Channel / Front-Channel Logout、FAPI 2.0 Security Profile。受け入れた差異は理由を付けて
  `conformance/expected.json` に書き、ほかの指摘が出たら失敗する。観点と差異は [oidc-conformance.md](oidc-conformance.md)
- WebAuthn：Relying Party の確かめ（Level 3 の 7.1・7.2）を 1 手順ずつ破る自動テストと、Chromium の仮想の認証器での登録・ログインを CI で
  動かす（[webauthn-conformance.md](webauthn-conformance.md)）。FIDO Alliance の公式の道具は、使うのに登録が要るので運営者が動かす

### 13.4 継続的な検査

- 変更ごと（`ci.yml`）：staticcheck、gosec、govulncheck
- 毎週（`security.yml`）：CodeQL、ファジング（外から来る入力を読む `Fuzz…` を `scripts/fuzz.sh` で順に）、OSV-Scanner（npm の依存）
- 依存の更新：全リポジトリで使う版を 1 か所で決めてそろえる。コンテナのイメージは Dependabot
- まだ無いもの：OpenSSF Scorecard、設定ファイルのファジング

### 13.5 脅威モデルと不変条件

[threat-model.md](threat-model.md) を設計変更のたびに更新する。次の不変条件はそれぞれテストを持ち、対応はそこの表にある。設定でも外せない。

テストの本体のハッシュを `docs/threat-model.sum` に置き、テストを消す・変えると CI（`scripts/invariants`）が失敗する。作り直した分は差分に出るので、
弱めていないかをレビューで見る。realm の分離は、realm に属する表の問い合わせがすべて `realm_id` で絞ることも確かめる（`TestQueriesAreBoundToRealm`）。

- 未ログインでメールが一致しても自動リンクしない（4.2）
- 最後の認証手段・最後の確認済みメールは本人が削除できない（4.3）
- 全ユーザーが確認済みのメールを1つ以上持つ（4.1）
- メールのコード・リンクは要求したフローの外で通らない。1要素目がメールなら、メールのコードは2要素目にならない（4.1）
- 本人確認の前は、アカウントの有無や状態で応答・応答時間が変わらない（4.9）
- セッショントークンの秘密部分はログ・イベントに出ない（5.2）
- ログイン・権限変更時にセッション ID が入れ替わる（5.2）
- 無効化した認証情報・停止中・有効期間外の対象では認証できず、関連セッションも使えない（4.6〜4.8）
- 変更がセッション検証に反映される遅れは上限を超えない（5.3）
- 復旧専用のセッションでは認証手段の登録しかできない（4.12）
- 共有 Org には常にオーナーがいる。個人ユーザーの退会は恒久的には妨げられない（4.10）
- 削除したユーザーの個人情報はデータ鍵の削除後に復号できない（4.10）
- 別 realm のデータは返らない（12章）
- 内部 ID は Storage の外（API の応答、Cookie、トークン、通知、監査ログの外部出力）に出ない（ADR 0045）
- 扱えないフィーチャーのデータがあれば起動せず、判定は拒否に倒れる（11.11）
- Org の設定はホスト先が許した範囲を超えて緩められない（2.8）

### 13.6 AI が書いたコード

別のエージェントにセキュリティ観点だけでレビューさせる。重要なコードは CODEOWNERS で人のレビューを必須にする。仕様に関わる実装には RFC の節番号を残す。

### 13.7 報告窓口と監査

`SECURITY.md` と GitHub の非公開脆弱性報告。対応期限と公開方針（Advisory、CVE）を明記する。成熟したら第三者監査（OSTIF 等への申請も検討）。

### 13.8 配布物

署名（Sigstore / cosign）、SBOM、SLSA provenance。再現可能ビルドを目指す。

- 公式イメージは全部入りと最小構成（`build/minimal.yaml`）。タグで GHCR に出し、cosign のキーレス署名、SBOM、provenance を付ける（`.github/workflows/release.yml`、ADR 0073）
- 依存先のライセンス文を `THIRD_PARTY_LICENSES.txt` にまとめ、イメージ（`/usr/share/iam/`）とリリースに入れる。`scripts/licenses` がバイナリのビルド情報から依存を読んで集め、ライセンス文の無い依存があればビルドを失敗させる。画面の JavaScript の分は、画面と一緒に `assets/licenses.txt` でも配る

### 13.9 成熟度

第三者監査までは README で「実験段階」と明記する。v1.0 の条件は roadmap.md。
