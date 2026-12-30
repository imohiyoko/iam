# OIDC の適合性メモ

OpenID Foundation の公式の適合試験（[conformance suite](https://gitlab.com/openid/conformance-suite)）の動かし方と結果、自動テストで
確かめている観点、既知の差異をまとめる。**ここにあるのは手元と CI で動かした結果で、OpenID Foundation の認定（OpenID Certified）では
ない**。認定は、公開した環境の結果を添えて運営者が申請する。

## 公式の試験

| プラン（[conformance/plans.mjs](../conformance/plans.mjs)） | 対象 |
| --- | --- |
| `config` | Discovery と JWKS（`oidcc-config-certification-test-plan`） |
| `basic` | Basic OP（`oidcc-basic-certification-test-plan`） |
| `formpost-basic` | Form Post Response Mode（`oidcc-formpost-basic-certification-test-plan`） |
| `rp-initiated-logout`・`backchannel-logout`・`frontchannel-logout` | ログアウトの 3 つの仕様 |
| `fapi2-sp-dpop` | FAPI 2.0 Security Profile Final。`private_key_jwt` と DPoP（`fapi2-security-profile-final-test-plan`） |

動かすには Docker・Go・Node 22 以上が要る。

```sh
echo "127.0.0.1 suite.localhost iam.localhost" | sudo tee -a /etc/hosts
cd conformance
npm ci && npx playwright install chromium
node run.mjs                # 全部（10 分前後）
node run.mjs basic fapi2    # 名前に basic・fapi2 を含むプランだけ
```

- 試験の本体（版を固定した公式のイメージ）と、空の DB の iam を手元で起動し、外には何も送らない。ログインなどの画面は Chromium が操作する。
  iam の設定は [conformance/iam.yaml](../conformance/iam.yaml)
- 試験の指摘（FAILURE と WARNING）を、理由を付けて受け入れた差異 [conformance/expected.json](../conformance/expected.json) と比べる。
  ほかの指摘が出るか、出なくなった差異が残っていれば失敗する
- CI（`.github/workflows/conformance.yml`）では、OIDC に関わるファイルを変えた PR と、毎週 1 回動かす。結果と画面の写しは成果物
  `conformance` に残る

### 結果（試験の版 release-v5.3.6、2026-12-30）

| プラン | PASSED | WARNING（受け入れた差異だけ） | REVIEW | SKIPPED | FAILED |
| --- | --- | --- | --- | --- | --- |
| `config` | 0 | 1 | 0 | 0 | 0 |
| `basic` | 0 | 30 | 4 | 1 | 0 |
| `formpost-basic` | 0 | 30 | 4 | 1 | 0 |
| `rp-initiated-logout` | 1 | 2 | 8 | 0 | 0 |
| `backchannel-logout` | 1 | 1 | 0 | 0 | 0 |
| `frontchannel-logout` | 1 | 1 | 0 | 0 | 0 |
| `fapi2-sp-dpop` | 1 | 45 | 4 | 3 | 0 |

- 指摘なしだけが PASSED になるので、受け入れた差異のある試験は WARNING になる。ML-DSA の鍵を JWKS に載せていること（下の差異）が
  ほとんどの試験に付く
- REVIEW は、エラーの画面やログイン画面が出たことを人が写しで確かめる試験
- SKIPPED は、iam が Discovery で対応を示していない機能（署名の無い `request` など）の試験

動かしていないもの：FAPI 2.0 の mTLS の組み合わせ、CIBA、OpenID4VCI、動的登録とそれが前提のプラン（iam は動的登録を持たない）。

## 自動テストで確かめている観点

| 観点（Basic OP の試験） | テスト |
| --- | --- |
| Discovery と issuer の一致、JWKS（`oidcc-discovery-*`） | `TestOIDCAuthorizationCodeFlow`、`TestOIDCE2EStandardRP`（zitadel/oidc の rp で Discovery から） |
| 認可コードフロー、ID トークンの署名とクレーム（`oidcc-server`） | `TestOIDCAuthorizationCodeFlow`、`TestOIDCE2EStandardRP`、`TestOIDCE2EMLDSARP` |
| client_secret_basic / post、private_key_jwt、none | `TestOIDCAuthorizationCodeFlow`（basic と post）、`TestOIDCPrivateKeyJWT`、`TestOIDCPublicClientMLDSAAndOrg` |
| nonce の受け渡しと、nonce なしの要求（`oidcc-ensure-request-without-nonce-*`） | `TestOIDCE2EMLDSARP`、`TestOIDCAuthorizationCodeFlow`（nonce なし）、`TestOIDCRefreshIntrospectRevoke`（リフレッシュの ID トークン） |
| UserInfo（GET と POST、Bearer）（`oidcc-userinfo-*`） | `TestOIDCAuthorizationCodeFlow`、`TestOIDCE2EStandardRP` |
| `prompt=none` で未ログインなら `login_required`、`prompt=login`（`oidcc-prompt-*`） | `TestOIDCAuthorizationCodeFlow` |
| `max_age`（`oidcc-max-age-*`） | `TestPKCEAndFreshness` |
| 認可コードの再利用の拒否と、出したトークンの失効（`oidcc-codereuse`） | `TestOIDCCodeReuse`、`TestFlowRequestAndCode` |
| ログインをやめたときの `access_denied` | `TestOIDCCancel` |
| PKCE の無い要求（`pkce_optional`）とダウングレードの防止 | `TestOIDCPKCEOptional` |
| PAR の `request_uri` の再読み込みと使い切り、FAPI 2.0 の client assertion の `aud` | `TestPAR`、`TestFAPI2HappyPathAndRejections` |
| 登録に無い redirect_uri の拒否（`oidcc-ensure-registered-redirect-uri`） | `TestOIDCAuthorizationCodeFlow` |
| state の受け渡し | `TestOIDCAuthorizationCodeFlow` |
| リフレッシュ（ローテーションと再利用検知）、イントロスペクション、失効 | `TestOIDCRefreshIntrospectRevoke`、`TestOIDCE2EStandardRP`（rs で RFC 7662） |
| Back-Channel Logout | `TestOIDCBackchannelLogout` |
| Device Authorization Grant（RFC 8628。フィーチャー `device_flow`） | `TestDeviceFlow`、`TestDeviceFlowClients`、`TestDeviceFlowE2EStandardRP`（zitadel/oidc の rp で Discovery から）、`TestDeviceFlow`（authn/provider） |
| CIBA（CIBA Core 1.0 の poll・ping。フィーチャー `ciba`） | `TestCIBAPollSelfService`、`TestCIBAPushPing`、`TestCIBAClients`、`TestCIBAACR`、`TestCIBAOff`、`TestBackchannel`（authn/provider） |
| Token Exchange（RFC 8693。`grant_types_supported`、`act`、`invalid_target`、元の失効の伝播。Basic OP の外） | `TestTokenExchangeDelegation`、`TestImpersonation`、`TestTokenExchangeOff` |
| RP-Initiated Logout（`oidcc-rp-initiated-logout-*`。フィーチャー `oidc_logout`）：Discovery の `end_session_endpoint`、`id_token_hint`（期限切れ・改ざん・別の連携先・別の realm）、登録と一致しない `post_logout_redirect_uri` の拒否、`state` の受け渡し、確認の画面 | `TestOIDCRPInitiatedLogout`、`TestOIDCE2ERPInitiatedLogout`（zitadel/oidc の rp で）、`TestOIDCRPInitiatedLogoutMultiRealm`、`TestEndSessionRequest` |
| Front-Channel Logout（`oidcc-frontchannel-*`）：`frontchannel_logout_uri` の iframe、`iss` と `sid`、CSP の `frame-src` | `TestOIDCRPInitiatedLogout`、`TestFrontChannelURLsAndHold` |
| `acr_values`・`claims` の `id_token.acr`、ID トークンの `acr`（フィーチャー acr。ADR 0093） | `TestACRIDTokenAndStepUp`、`TestACRFeatureOff` |
| OpenID4VCI 1.0 の発行者（Pre-Authorized Code・tx_code、scope の Authorization Code Flow、nonce、jwt の proof、SD-JWT VC、Token Status List。フィーチャー `openid4vci`） | `TestVCIPreAuthorizedFlow`、`TestVCITxCode`、`TestVCIAuthorizationCodeFlow`、`TestVCIOfferNeedsRecentAuth`、`TestVCIAccountDeletionRevokes`、`TestVCIRealmPathMetadata`、`TestVCIDisabled`、`TestVerifyProof`（authn/vci） |

## 既知の差異

- **既定では RS256 で署名しない。** ID トークンは ES256 か ML-DSA-65（9.3）。Basic OP の試験は RS256 を前提にするので、
  フィーチャー `rs256`（ADR 0122）を有効にして連携先を `RS256` で登録するか、ES256 で登録して実行する
- **PKCE を既定で求める。** 機密の連携先にも S256 を求める（OAuth 2.0 Security BCP）。PKCE を送れない RP は、機密の連携先だけ
  `pkce_optional` で外せる（ADR 0168）。Basic OP の試験は PKCE を送らないので、これを付けて登録する
- **JWKS に ML-DSA-65 の鍵を載せる。** 試験の本体は `kty: AKP` を読めず、警告にする
- **ID トークンに `email`（`scope=email` のとき）と `org_id`（Org に入っているとき）を載せる。** 試験は警告にする
- **`response_mode` は既定で `query` だけ。** フィーチャー `form_post`（ADR 0124）なら `form_post` も受ける。`fragment`、`response_type` の `code` 以外は扱わない
- **`request` / `request_uri`（PAR の外）と `claims` パラメーターを受けない。** 前の 2 つは `request_not_supported`・
  `request_uri_not_supported` で連携先に戻し、`claims` は無視する。
  フィーチャー acr がオンなら `claims` の `id_token.acr` だけを読む（`claims_parameter_supported` は出さない）
- **満たせない `acr_values` は任意の要求でも断る。** フィーチャー acr がオンなら、ログインし直しても満たさないとき
  `unmet_authentication_requirements` で戻る（ADR 0093）。`essential` の有無を区別しない
- **スコープは既定で `openid` と `email` だけ。** フィーチャー `standard_claims`（ADR 0127）なら `profile`・`address`・`phone` も扱い、
  カスタム属性に対応付けたクレームを返す。対応付けの無いクレームと `updated_at` は返さない
- **同意画面を出さない。** 連携先はファーストパーティだけ（ADR 0026）。`prompt=consent` は無視する
- **動的クライアント登録をしない**（連携先は管理 API で登録する。M5 の対象外）
- リフレッシュで出す ID トークンには `nonce` を入れない（OIDC Core 12.2。最初の nonce を照合する RP では、リフレッシュの後の
  照合を外す）
- `offline_access` はフィーチャー `offline_access`（既定オフ）で、連携先ごとに許したときだけ扱う（ログアウトから切り離した認可。ADR 0126）。
  それ以外では無視し、リフレッシュトークンはログインの系列に結び付く（ADR 0066）
- Device Authorization Grant（ADR 0095）は `openid` スコープを求め、認可コードフローと同じく ID トークンを返す（OAuth だけの
  device_authorization は受けない）。ID トークンに `nonce` は無い。`verification_uri_complete` で開いても確認の画面を省かない。
  zitadel/oidc の `op.Server` の `DeviceAuthorization`・`DeviceToken` で受け、状態は `authn/provider` が EphemeralStore に置く
- CIBA（ADR 0114。フィーチャー `ciba`、既定オフ）は poll と ping だけで、push モード・署名した要求（`request`）・
  `login_hint_token`・`user_code` は扱わない。機密の連携先だけ。zitadel/oidc は CIBA を持たないので、backchannel authentication
  エンドポイントと token エンドポイントの CIBA の grant は `op.Server` の前で受ける。ID トークンに `nonce` は無い
- OpenID4VCI（ADR 0119。フィーチャー `openid4vci`、既定オフ）は、オンのときだけ `grant_types_supported` に
  `urn:ietf:params:oauth:grant-type:pre-authorized_code` と `pre-authorized_grant_anonymous_access_supported` を載せる。Pre-Authorized Code の
  grant は `op.Server` の前で受ける。定義のスコープを含む認可要求は `openid` 無しでも受け、そのときは ID トークンを返さない
- Token Exchange（RFC 8693。フィーチャー `token_exchange`、既定オフ）は、オンのときだけ `grant_types_supported` に
  `urn:ietf:params:oauth:grant-type:token-exchange` を載せる。発行するのは `access_token` だけで、`refresh_token`・`id_token`・
  `jwt` の `requested_token_type` は `invalid_request`。なりすましは Keycloak と同じ拡張のパラメーター `requested_subject` で求める（ADR 0099）
- RP-Initiated Logout と Front-Channel Logout はフィーチャー `oidc_logout`（既定オフ。ADR 0094）。試験ではこれを有効にする
  - `id_token_hint` がブラウザのセッション（`sid` と `sub`）と合わない・無いときは確認の画面を出す。試験の「ログアウトの
    画面が出たら押す」の手順で進める
  - 正しくない要求（登録と一致しない `post_logout_redirect_uri`、検証できない `id_token_hint`、連携先が分からないのに
    `post_logout_redirect_uri` があるなど）は、戻り先に戻さずエラーの画面（400）で止める
  - `logout_hint` は受けるが使わない。`ui_locales` は画面の言語（en・ja）にだけ使う
  - 退役から `oidc.retired_key_ttl`（既定 7 日）を過ぎた鍵で署名した `id_token_hint` は検証できないので拒む
  - Session Management（`check_session_iframe`）は扱わない
