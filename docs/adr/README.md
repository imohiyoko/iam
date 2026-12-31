# ADR（設計判断の記録）

設計上の重要な判断と、その理由を記録する。現在の仕様の全体像は [design.md](../design.md) を参照。

## 運用

- 新しい判断をしたら、次の番号でファイルを追加する（[template.md](template.md)）
- 承認済みの ADR は書き換えない。判断を変えるときは新しい ADR を作り、古い ADR の状態を「置き換え: NNNN」にする
- design.md は「今どうなっているか」、ADR は「なぜそうしたか」を書く

## 一覧

| 番号 | タイトル | 状態 |
|---|---|---|
| [0001](0001-authn-authz-monorepo.md) | 認証と認可を同一リポジトリの別モジュールにする | 承認 |
| [0002](0002-go.md) | 実装言語に Go を使う | 承認 |
| [0003](0003-ports-and-adapters.md) | 外部依存をポート & アダプタで切り離し、必須の製品を持たない | 承認 |
| [0004](0004-storage-adapter-native.md) | Storage アダプタは DB ごとに内部を最適化する | 承認 |
| [0005](0005-crypto-no-rsa-pqc.md) | RSA を自前の鍵で使わず、耐量子暗号を併用する | 一部置き換え: 0089 |
| [0006](0006-passkey-rs256.md) | 外部の RS256（passkey 等）は受け入れ、警告の対象にする | 承認 |
| [0007](0007-auth-warnings.md) | 全認証経路に共通の警告の仕組みを持つ | 承認 |
| [0008](0008-hosted-login-and-api.md) | ホスト型ログイン画面と公開 API の2本立てにする | 承認 |
| [0009](0009-notifier-delegated.md) | メールなどの配送は外部に任せる | 置き換え: 0031 |
| [0010](0010-feature-toggles.md) | 機能をフィーチャー単位で取捨選択できるようにする | 承認 |
| [0011](0011-build-time-features.md) | ビルド時にフィーチャーを選択し、台帳で構成変更を保証する | 承認 |
| [0012](0012-extensible-data-model.md) | データモデルは最初から拡張可能な形にする | 承認 |
| [0013](0013-org-feature-personal-org.md) | Org をフィーチャーにし、有効時は個人 Org を自動作成する | 承認 |
| [0014](0014-pii-encryption-minimization.md) | 個人情報は暗号化し、持たなくてよいものは持たない | 承認 |
| [0015](0015-test-separation.md) | フィーチャーのテストと DB のテストを切り離す | 承認 |
| [0016](0016-license-apache.md) | ライセンスを Apache-2.0 にする | 承認 |
| [0017](0017-session-id.md) | セッションは公開用の ID と秘密のトークンに分ける | 承認 |
| [0018](0018-suspension-and-validity.md) | 停止と有効期間を時刻で判定し、停止には種別を付ける | 承認 |
| [0019](0019-quota-as-precondition.md) | Org の人数上限は Membership の前提条件として扱う | 承認 |
| [0020](0020-leaving-and-deletion.md) | 退会の可否はユーザーの種類で決め、削除は猶予期間と crypto-shredding で行う | 承認 |
| [0021](0021-opaque-access-tokens.md) | アクセストークンは不透明トークンにする | 一部置き換え: 0089 |
| [0022](0022-deny-reason-disclosure.md) | 拒否理由は本人確認の後にだけ返す | 承認 |
| [0023](0023-admin-model.md) | 管理権限は realm の運営者ロールと Org のロールの2層で表す | 承認 |
| [0024](0024-session-validity-cache.md) | セッションの有効性をキャッシュし、反映遅れの上限を保証値とする | 承認 |
| [0025](0025-account-recovery.md) | アカウント復旧は複数の経路と復旧専用のセッションで行う | 承認 |
| [0026](0026-first-party-clients.md) | 連携先は当面ファーストパーティのみとする | 置き換え: 0089 |
| [0027](0027-layered-session-lifetime.md) | セッションの寿命はホスト → realm → Org の階層で設定する | 承認 |
| [0028](0028-time-handling.md) | 時刻は UTC で扱い、タイムゾーンは日付入力の変換にだけ使う | 承認 |
| [0029](0029-audit-retention.md) | 監査ログはホスト先が決めた保持期間で削除し、ハッシュチェーンはチェックポイントで切り詰める | 承認 |
| [0030](0030-security-assurance.md) | 第三者のレビュー不足を、機械による検証と外部の基準で補う | 承認 |
| [0031](0031-notifier-ids-only.md) | 通知は ID だけを渡し、文面・URL・配送は外部が行う | 一部置き換え: 0156 |
| [0032](0032-username-password-signup.md) | ID とパスワードだけでログインできるアカウントを許可する | 置き換え: 0037 |
| [0033](0033-security-settings-hierarchy.md) | どこまで厳しくするかは、ホスト先と Org の設定で決める | 承認 |
| [0034](0034-email-required.md) | すべてのユーザーに確認済みのメールアドレスを1つ以上持たせる | 承認 |
| [0035](0035-id-login-requires-second-factor.md) | ID（ユーザー名）でのログインには2要素目を必須にする | 置き換え: 0037 |
| [0036](0036-membership-email-and-login-hints.md) | Membership ごとにメールアドレスを結び付け、ログインの手がかりで Org を選ぶ | 承認 |
| [0037](0037-no-usernames.md) | ユーザー名（独自の ID）は持たず、パスワードはメールアドレスと組み合わせる | 承認 |
| [0038](0038-library-selection.md) | OIDC は zitadel/oidc、JOSE は jwx、WebAuthn は go-webauthn を使う | 承認 |
| [0039](0039-implementation-basics.md) | 実装の基本（HTTP、SQL、マイグレーション、ID、M1 のログイン方法） | 承認 |
| [0040](0040-spike-mldsa-opaque-signer.md) | ML-DSA-65 の ID トークンは go-jose の OpaqueSigner で署名でき、kid は自前で付ける | 承認 |
| [0041](0041-spike-jwks-akp.md) | AKP（ML-DSA-65）の鍵を含む JWKS は jwx で出力し、主要な Go の RP がそのまま読める | 承認 |
| [0042](0042-spike-sqlite-count-then-insert.md) | SQLite の書き込みトランザクションは BEGIN IMMEDIATE で直列化する | 承認 |
| [0043](0043-spike-fake-clock-ttl.md) | 有効期限は Clock ポートで判定し、偽の時計で時刻の境界をテストする | 承認 |
| [0044](0044-latency-baseline.md) | 主要操作のレイテンシの基準値と、CI での計測 | 承認 |
| [0045](0045-internal-and-external-ids.md) | 内部 ID と外部 ID を分け、採番の方式を差し替えられるようにする | 承認 |
| [0046](0046-m1-login-flows.md) | M1 のログインの流れ（メールのフロー、通知の claim、OAuth）の細部 | 承認 |
| [0047](0047-m1-login-guards.md) | M1 のログインの守り（警告、応答時間の下限、レートリミット）の細部 | 承認 |
| [0048](0048-operator-bootstrap-and-admin-auth.md) | 最初の運営者の作成と、管理 API の運営者の認証 | 承認 |
| [0049](0049-passkey-details.md) | passkey の細部（Relying Party、本人確認、無効化と再登録の拒否） | 承認 |
| [0050](0050-second-factor.md) | 2段階認証（制限つきのセッション、TOTP、2要素目の passkey） | 承認 |
| [0051](0051-password.md) | メール + パスワード（フィーチャー password）の細部 | 承認 |
| [0052](0052-admin-credential-revocation.md) | 運営者による認証情報の無効化 | 承認 |
| [0053](0053-user-suspension-and-validity.md) | ユーザーの停止と有効期間 | 承認 |
| [0054](0054-account-recovery.md) | アカウントの復旧 | 承認 |
| [0055](0055-org-foundation.md) | Org の土台（個人 Org、共有 Org、後からの有効化） | 承認 |
| [0056](0056-invitations-and-membership-email.md) | 招待と Membership ごとのメール | 承認 |
| [0057](0057-org-selection-and-switching.md) | Org の決定と切り替え | 承認 |
| [0058](0058-org-and-membership-suspension.md) | Org と Membership の停止と有効期間 | 承認 |
| [0059](0059-leaving-removal-and-transfer.md) | 退会・除名・オーナーの譲渡 | 承認 |
| [0060](0060-org-deletion-and-scheduled-cleanup.md) | Org の削除と、予約した後始末 | 承認 |
| [0061](0061-account-deletion.md) | アカウントの削除 | 承認 |
| [0062](0062-org-tier-settings.md) | 設定の Org の段（セッションの寿命と警告のアクション） | 承認 |
| [0063](0063-audit-client-data.md) | 監査ログの IP と User-Agent の暗号化 | 承認 |
| [0064](0064-authz-roles-groups-check.md) | ロール・付与・Group と認可の判定 | 承認 |
| [0065](0065-oidc-clients-and-signing-keys.md) | OIDC の連携先の登録と ID トークンの署名鍵 | 承認 |
| [0066](0066-oidc-authorization-code-flow.md) | OIDC の認可コードフローと、トークンをログインの系列に結び付けること | 一部置き換え: 0089、0126 |
| [0067](0067-postgres-adapter.md) | PostgreSQL のアダプタは SQLite のアダプタから作り、advisory lock で直列化する | 承認 |
| [0068](0068-storage-export-import.md) | Storage の書き出しと読み込み（移行）は表ごとの行を JSON Lines で運ぶ | 承認 |
| [0069](0069-org-login-policy.md) | Org のログインポリシーは Org の設定に持ち、ログインと切り替えのときに判定する | 承認 |
| [0070](0070-quota.md) | Quota は時刻ごとの上限と人数で判定し、区切りの時刻だけを調べる | 承認 |
| [0071](0071-siem-outputs.md) | SIEM 向けの出力は EventSink のアダプタで、形式と個人情報の出し方を出力先ごとに選ぶ | 承認 |
| [0072](0072-retention.md) | 保持期間は1つの掃除のループで消し、監査ログはチェックポイントを残して先頭から切り詰める | 承認 |
| [0073](0073-build-and-feature-toggle.md) | iam build は imports.go を差し替えてビルドし、フィーチャーの無効化はデータが 0 件になって完了する | 承認 |
| [0074](0074-service-accounts.md) | 汎用サービスアカウントは管理 API で作り、API キーか client credentials の短命トークンで管理 API を使う | 一部置き換え: 0089 |
| [0075](0075-org-domain-verification.md) | Org のドメインの所有は DNS の TXT で証明し、証明済みのドメインは realm で1つの Org だけが持つ | 承認 |
| [0076](0076-org-managed-users.md) | Org 管理ユーザーは users.managed_org_id で表し、既存のユーザーは本人の同意で切り替える | 承認 |
| [0077](0077-org-sso.md) | Org 専用 SSO は Org の管理ユーザーのための OIDC の connection にする | 承認 |
| [0078](0078-org-hierarchy.md) | Org 階層は親の付与と org_role を子孫の判定に効かせ、祖先の一覧を書き込み時に計算する | 承認 |
| [0079](0079-nested-groups.md) | Group のネストは同じ範囲に限り、含む Group の一覧を管理の操作で計算する | 承認 |
| [0080](0080-custom-attributes.md) | カスタム属性は realm ごとの定義と JSON の値で持ち、トークンにはスコープ attributes で載せる | 承認 |
| [0081](0081-flow-hooks.md) | フロー フックは同期の判定だけを持ち、トランザクションの中でタイムアウトを付けて呼ぶ | 承認 |
| [0082](0082-account-merge.md) | アカウント統合は両方のログインで証明し、統合元の個人 Org は残して中身を新しい Org に移す | 承認 |
| [0083](0083-multi-realm.md) | 複数 realm は1つの App のまま要求ごとに realm を決め、realm ごとのサービスの組に渡す | 承認 |
| [0084](0084-auth-context-and-risk-in-authz.md) | 認証の文脈とリスクを認可の条件にする | 承認 |
| [0085](0085-my-groups-and-group-scoped-read.md) | 本人の Group の一覧と、Group に限った所属の参照 | 承認 |
| [0086](0086-audit-chain-key.md) | 監査ログのハッシュチェーンは KeyStore の監査の鍵で HMAC にし、鍵なしに戻ることを改ざんとみなす | 承認 |
| [0087](0087-org-domain-recheck.md) | 証明済みのドメインは定期的に TXT を確かめ直し、猶予の間ずっと無ければ証明を外す | 承認 |
| [0088](0088-trusted-proxies.md) | 信頼できるプロキシを設定で決め、その後ろでは X-Forwarded-For を右から読んで接続元を求める | 承認 |
| [0089](0089-enterprise-full-scope.md) | エンタープライズ向けに全部入りを目指し、以前に除外した機能もフィーチャーとして含める | 承認 |
| [0090](0090-authenticator-plugins.md) | 認証方式を共通のポートを持つプラグインにし、1 方式 1 ディレクトリで持つ | 承認 |
| [0091](0091-process-roles.md) | 同じバイナリを役割ごとに別のプロセスで動かせるようにする | 承認 |
| [0092](0092-authenticator-port-implementation.md) | 認証方式のポートは汎用の認証情報のストアと封をしたフローで動かし、HOTP を最初の方式にする | 承認 |
| [0093](0093-acr-aal-step-up.md) | 認証の強さは amr から AAL を求めて acr で出し、足りなければ step-up（RFC 9470）を求める | 承認 |
| [0094](0094-oidc-rp-initiated-and-front-channel-logout.md) | RP-Initiated Logout はセッションと合う id_token_hint のときだけ確かめずに終え、Front-Channel Logout は完了の画面の iframe で知らせる | 承認 |
| [0095](0095-device-authorization-grant.md) | Device Authorization Grant は状態を EphemeralStore に置き、承認は本人のログインと確認の画面で行う | 承認 |
| [0096](0096-passkey-attestation.md) | passkey の attestation を MDS と設定の信頼の起点で確かめ、認証器のポリシーを realm と Org の段で判定する | 承認 |
| [0097](0097-admin-read-api.md) | 管理 API の一覧・取得・検索は運営者ロールに読み取りの権限を足し、メールはブラインドインデックスの完全一致で引く | 承認 |
| [0098](0098-saml-sp.md) | 外部 IdP としての SAML 2.0 は goxmldsig で署名を確かめ、プロトコルの確認は自前の薄い層で行う | 承認 |
| [0099](0099-token-exchange.md) | Token Exchange（RFC 8693）で委任となりすましを扱い、交換したトークンを元の認可とログインの系列に結び付ける | 承認 |
| [0100](0100-audit-query-and-event-subscriptions.md) | 監査ログは索引の列で照会してペイロードで確かめ直し、Webhook の購読は監査ログを outbox にして購読ごとの位置で送る | 承認 |
| [0101](0101-port-totp-and-password.md) | TOTP とパスワードを認証方式のポートに載せ、方式専用の表から authn_credentials へ起動時に移す（移行は未公開のため外した） | 承認 |
| [0102](0102-ldap.md) | LDAP / Active Directory は外部 ID の connection として扱い、サービスアカウントで探して本人で bind し、同期は止めることだけを自動にする | 承認 |
| [0103](0103-x509-client-certificates.md) | X.509 のクライアント証明書（スマートカードを含む）は認証方式のプラグインにし、証明書はコアが mTLS かプロキシのヘッダーから渡す | 承認 |
| [0104](0104-sms-voice-otp-and-push-approval.md) | SMS・音声の OTP とプッシュの承認は認証方式のプラグインにし、送信はポートの先のアダプタが行う | 承認 |
| [0105](0105-risk-based-login-protection.md) | ログインの守りは、アカウント単位のロックアウト・端末の記憶・ログインのリスクの点数・ボット対策の 4 つのフィーチャーに分ける | 承認 |
| [0106](0106-port-passkey.md) | passkey を認証方式のポートに載せ、無効化した credential ID は汎用の退役した検索キーで再登録を拒み、方式専用の表から authn_credentials へ起動時に移す（移行は未公開のため外した） | 承認 |
| [0107](0107-kerberos-spnego.md) | Kerberos / SPNEGO は realm ごとの keytab で AP-REQ を確かめる認証方式のプラグインにし、プリンシパルは登録・メール・LDAP の規則でユーザーに結び付ける | 承認 |
| [0108](0108-openid4vp-verifier.md) | OpenID4VP の検証者は認証方式のプラグインにし、SD-JWT VC を信じる発行者の鍵だけで確かめて、本人の結び付けで利用者を引く | 承認 |
| [0109](0109-personal-access-tokens.md) | 本人の Personal Access Token は権限の名前のスコープで本人の権限を絞り、ハッシュだけを持つ不透明なトークンにする | 承認 |
| [0110](0110-wsfed-passive-idp.md) | WS-Federation のパッシブ要求者プロファイルを IdP として持ち、トークンは realm の ES256 の鍵で XML 署名する | 承認 |
| [0112](0112-par-and-resource-indicators.md) | PAR・AS メタデータ・Protected Resource Metadata を足し、自前の API に向けたトークンは realm に登録したリソースに限って resource で 1 つ選ぶ | 一部置き換え: 0146 |
| [0113](0113-sender-constrained-tokens.md) | 送信者制約トークンは DPoP と OAuth の mTLS の 2 つのフィーチャーにし、iam の資源でも結び付けを確かめる | 承認 |
| [0114](0114-ciba.md) | CIBA は状態を EphemeralStore に置き、本人の承認はプッシュの端末と本人の API で受ける | 承認 |
| [0115](0115-saml-idp.md) | SAML 2.0 の IdP を持ち、要求は登録した SP の完全一致と署名で確かめ、応答は realm の ES256 の鍵で XML 署名する | 承認 |
| [0116](0116-workload-identity-federation.md) | Workload Identity Federation は RFC 8693 の交換で外部の JWT をサービスアカウントのトークンに替え、条件は完全一致・一覧・前方一致に限る | 承認 |
| [0117](0117-fapi2-security-profile.md) | FAPI 2.0 Security Profile は連携先と realm の単位のプロファイルにし、PAR・送信者制約・認証方式・アルゴリズムを登録と実行の両方で強いる | 承認 |
| [0119](0119-openid4vci-issuer.md) | OpenID4VCI の発行者は realm の issuer と同じ認可サーバーにし、SD-JWT VC を realm の ES256 の鍵で署名して、Token Status List で失効させる | 承認 |
| [0120](0120-introspection-principals-and-callers.md) | イントロスペクションに主体の種類と認証の方式を載せ、API キーの検証とリソースを確かめてよい連携先の限定はどちらも既定オフで足す | 承認 |
| [0121](0121-connected-permission-namespace.md) | 連携先の権限は登録したカタログの接頭辞の下に置き、IAM 自身の権限と字面で分け、判定は呼び出し元が受け持つカタログに限る | 承認 |
| [0123](0123-jwt-access-tokens.md) | JWT のアクセストークン（RFC 9068）は既定オフのフィーチャーにし、トークンの行を残して iam の側の検証と失効は今までどおりにする | 承認 |
| [0124](0124-form-post-response-mode.md) | `response_mode=form_post` は既定オフのフィーチャーにし、応答を 1 回限りで預けて自動 POST の画面で返す | 承認 |
| [0128](0128-session-binding.md) | ログインの後のセッションの端末・接続元の変化を見て、乗っ取りの兆候を記録し、リスク・失効・通知につなぐ | 承認 |
| [0130](0130-scoped-and-self-releasable-locks.md) | 高リスクのユーザー・Org のロックは停止を広げて作り、適用範囲（連携先・操作の名前空間）・本人による解除・印だけのロックを足す | 承認 |
| [0127](0127-standard-claims.md) | profile・phone・address の標準クレームは、カスタム属性に対応付けて出す | 承認 |
| [0126](0126-offline-access.md) | offline_access は既定オフのフィーチャーにし、連携先ごとに許した認可だけをログアウトから切り離す | 承認 |
| [0125](0125-rsa-xml-signatures.md) | SAML の IdP と WS-Federation の RSA-SHA256 の署名は、フィーチャー rs256 で SP・RP ごとに選べるようにする | 承認 |
| [0122](0122-rs256-id-tokens.md) | RS256 の ID トークンは既定オフのフィーチャーにし、realm ごとに RSA 3072 の鍵を足して連携先ごとに選ばせる | 承認 |
| [0118](0118-shared-signals-framework.md) | Shared Signals Framework は監査ログを outbox にした送信側と、許した動作だけを行う受信側の 2 つのフィーチャーにする | 承認 |
| [0129](0129-account-management-module.md) | アカウント管理を認証・認可と並ぶモジュール account にし、同じバイナリの役割 account として分けて動かせるようにする | 承認 |
| [0131](0131-entitlements-module.md) | 課金のプランと利用権は IAM の外のモジュール entitlements に持たせ、利用権とシートの割り当ての 2 つの記録と 1 つの判定で表す | 承認 |
| [0132](0132-access-history.md) | 本人に見せるアクセス履歴は、監査ログを後から読んで作るサービス単位の写しにする | 承認 |
| [0133](0133-takeover-response.md) | 乗っ取りには本人が気づいて止める：先にいた系列を守り、相手の系列を切り、端末を締め出し、相手が足したものを戻す | 承認 |
| [0134](0134-session-lifetime-by-aal.md) | セッションの寿命に、結んだ認証の強さ（AAL と、その中の細かい段階）ごとの上限を設定で置けるようにする | 承認 |
| [0135](0135-impersonation-requests.md) | なりすまし（代理ログイン）は、承認済みで期限内の依頼があるときだけ許し、依頼の取り消しは発行済みのトークンにもすぐ効かせる | 承認 |
| [0136](0136-login-lineage-in-audit-log.md) | 監査ログのイベントにログインの系列の ID（`sid`）を付け、系列の終わりを必ず 1 回記録する | 承認 |
| [0137](0137-scim-server.md) | Org の人事システムからの入社・異動・退職は、Org のサービスアカウントで呼ぶ SCIM 2.0 のサーバーで受け、SCIM で作ったものだけを扱わせる | 承認 |
| [0138](0138-time-bound-grants.md) | ロールの付与と Group の所属に有効期間を持たせ、効くかどうかは判定のたびに時刻から決める。期限付きで持つ権限は、その期限を越えて渡せない | 承認 |
| [0139](0139-access-review.md) | アクセスの棚卸しは、始めたときの Org の付与と Group の所属の写しを 1 件ずつ見直して記録し、期限までに見直されなかったものは Org が選んだとおりに残すか外す | 承認 |
| [0140](0140-trace-context.md) | 要求の trace-id（W3C Trace Context）を監査ログ・ログ・外への呼び出しに載せる。管理 API は呼び出し元のものを引き継ぎ、公開 API は設定したときだけ引き継ぐ | 承認 |
| [0141](0141-org-service-accounts.md) | Org の管理者は公開 API で自分の Org のサービスアカウントを作り、使える API は運営者が開いたものに限る。強いサービスアカウントは、止まっている間も扱えない | 承認 |
| [0142](0142-authorization-org-parameter.md) | 認可要求の `org` は、出すトークンの Org だけを決め、ブラウザのセッションの active な Org は替えない。トークンは向けた Org の寿命でも切れる | 承認 |
| [0143](0143-org-listing-for-clients.md) | 本人の入れる Org の一覧は、許した機密の連携先だけに、本人のアクセストークンと引き換えに専用の口で返す。UserInfo・ID トークン・イントロスペクションには載せない | 承認 |
| [0144](0144-account-screens-with-shared-ui.md) | 本人と運営者の画面は共通の部品 imohiyoko-ui で作り、CI と Dockerfile でビルドしてバイナリに埋め込む。ログイン画面は今のまま | 承認 |
| [0145](0145-admin-console-oidc-bff.md) | 運営者の画面は管理のリスナーの OIDC クライアント（BFF）にし、認可コード + PKCE で管理 API に向けたトークンを受ける | 承認 |
| [0146](0146-service-account-client-credentials-on-token-endpoint.md) | サービスアカウントの client credentials を公開の `/oauth2/token` でも受け、出すのは開いたリソースに向けたトークンだけにする | 承認 |
| [0147](0147-ssf-risk-level-change.md) | SSF の受信側で CAEP の risk-level-change を受け、登録ごとに決めたリスクの種類の点数にする。点数で何をするかは今の要件とロックで決める | 承認 |
| [0148](0148-service-account-seats.md) | サービスアカウントは人のシートと別の枠で数え、プランごとに開く機能を絞る。無料枠は連携先ごとの設定とプランで決める | 承認 |
| [0149](0149-app-access.md) | 連携先ごとに、使える Org・Group・人を絞れるようにする。絞っていない連携先は今までどおり全員が使える | 承認 |
| [0150](0150-risk-confirmation.md) | ほかのサービスから受けた兆候をアクセス履歴で本人に尋ね、答えを標準の risk-level-change で返す。「自分だ」は前から持っていた認証手段で | 承認 |
| [0151](0151-user-cli.md) | 利用者の CLI は既存のログイン API と認可コードフローだけを使い、秘密は OS の保管庫に置く。ワンタイムコードの鍵は預からない | 承認 |
| [0152](0152-operator-passkey.md) | 運営者の操作（管理 API・運営者の画面・運営者の権限の PAT の発行）には、この iam に登録した passkey での認証を求める。既定でオン | 承認 |
| [0153](0153-org-sso-auto-require.md) | Org が最初の SSO をつないだら、active なメンバー全員が SSO で入れると確かめられた時点で require_sso を自動でオンにする。Org がオフにしたら戻さない | 承認 |
| [0154](0154-user-import-with-password-hashes.md) | 他の認証基盤の利用者を、パスワードのハッシュごと取り込む。元の形式は照合だけに使い、初めてのログインで argon2id に作り直す | 承認 |
| [0155](0155-kms-wrapped-keys.md) | KeyStore の鍵の組は KMS（AWS KMS・Google Cloud KMS・Vault の Transit）の鍵で包んで置けるようにし、KMS は起動のときだけ呼ぶ | 承認 |
| [0156](0156-smtp-notifier.md) | 通知のメールを iam から直接送る SMTP の Notifier を、選べるアダプタとして足す。既定は 0031 のまま | 承認 |
| [0157](0157-metrics.md) | 障害に気付くためのメトリクスを、専用の待ち受けに Prometheus の形式で出す。ラベルにはコードで決まる値だけを使い、集めるときに保存先へ問い合わせない | 承認 |
| [0158](0158-terms-acceptance.md) | 規約の版と本人の同意を記録する。文面は持たず URL とハッシュだけを登録し、同意していない人のログインは止めない | 承認 |
| [0159](0159-usage-metering-in-billing.md) | 使った量での課金は、利用権ではなく billing で数える。重み・足し上げ・決済サービスへの報告も billing に置く（0148 の案を一部置き換え） | 承認 |
| [0160](0160-data-export.md) | 本人のデータの書き出しは、本人の API の応答をそのまま 1 つの JSON にまとめて、直近の本人確認の後にその場で返す。サーバーには置かない | 承認 |
| [0161](0161-backchannel-logout-public-addresses.md) | Back-Channel Logout は既定で公開のアドレスにだけ送り、社内のアドレスは設定で許す | 承認 |
| [0162](0162-account-sign-in-methods-screen.md) | 本人の画面で認証手段を変えられるようにし、画面はいつも配る | 承認 |
| [0163](0163-enroll-and-recover-in-account-screen.md) | ログインの途中の2要素目の登録と、復旧は、本人の画面で続ける | 承認 |
| [0164](0164-password-change-release-and-lock-duration.md) | パスワードの変更で本人が外せるロックと、長さ（秒）で指定するロックを足す | 承認 |
| [0165](0165-org-strength-policy-in-use.md) | Org が求める認証の強さは、ログイン中のセッションと発行済みのトークンにも効かせる。強さは `aal` でサービスに渡す（0069 の一部を置き換え） | 承認 |
| [0166](0166-read-only-transactions.md) | 読むだけのトランザクションは順番を待たずに進め、書き込みは1つずつのまま DB との往復を減らす（0042・0067 の一部を置き換え） | 承認 |
| [0167](0167-screens-in-japanese-and-english.md) | 本人の画面と運営者の画面を、ブラウザの言語に合わせて日本語か英語で出す。日本語の文をそのまま鍵にする | 承認 |
| [0168](0168-pkce-optional-clients.md) | 機密の連携先は、登録のときに PKCE の必須を外せる（0066 の一部を置き換え） | 承認 |
| [0169](0169-authorization-request-lifecycle.md) | 認可要求は、認可コードを出したときに使い切る。やめたら連携先に戻し、コードの使い回しではトークンも失効させる（0112 の一部を置き換え） | 承認 |
| [0170](0170-admin-sdk.md) | 管理 API の Go の SDK を同じリポジトリに置き、設定の種類によらず同じ形で作成・比較・変更できるようにする | 承認 |
| [0171](0171-terraform-provider.md) | Terraform・OpenTofu のプロバイダを同じリポジトリに置き、リソースの項目は SDK の型から作る | 承認 |
