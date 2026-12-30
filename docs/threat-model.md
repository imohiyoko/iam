# 脅威モデル

何を、誰から、どう守るか。守れないものは何か。設計を変えたら、ここも直す（design.md 13.5）。対策の詳しい仕様は design.md の各章にある。

第三者の監査はまだ受けていない（design.md 13.9）。この文書は作った側の分析で、監査の代わりにはならない。

## 1. 守るもの

| もの | 漏れる・書き換えられると |
|---|---|
| 認証情報（パスワードのハッシュ、TOTP の種、passkey の公開鍵、復旧コード） | なりすまし、総当たり |
| セッション・トークン・認可コード | その期限の間のなりすまし |
| 鍵（マスター鍵、インデックス鍵、監査の鍵、署名鍵） | 個人情報の復号、偽のトークン |
| 個人情報（メール、IP、User-Agent、属性） | プライバシーの侵害、狙った詐欺 |
| 権限（ロールの付与、Org の所属、Org の設定） | ほかの Org・realm への侵入 |
| 監査ログ | 侵入の跡を追えない |

## 2. 信頼の境界

| 境界 | 外側から来るもの | 内側で信じる前提 |
|---|---|---|
| 公開 API（`server.public_addr`） | 誰でも送れる要求 | 無し。すべて疑う |
| 管理 API（`server.admin_addr`） | 運営者とサービスアカウントの要求 | 内部のネットワークからだけ届く。届いても、認証と権限の確認は省かない |
| メトリクス（`server.metrics_addr`） | Prometheus | 認証が無い。Prometheus からだけ届く |
| リバースプロキシ | 接続元の IP、クライアント証明書のヘッダー | 接続元の IP は `server.trusted_proxies`、証明書のヘッダーは `server.client_certificates.proxies` に書いたアドレスから来たものだけを信じる |
| 外部の IdP・LDAP・Kerberos | 本人の主張 | その IdP で本人であること。メールの一致では、既にいるユーザーに結び付けない |
| 連携先（OIDC・SAML・WS-Federation） | 認可要求、戻り先 | 登録した戻り先とクライアントの認証だけ |
| ホスト先のコード（フック、組み込み、プラグイン） | 判断の結果 | 同じプロセスで動くものは iam と同じだけ信じる |
| Storage | 保存したデータ | 読まれても個人情報と秘密は読めない。書き換えは、鍵付きのチェーンで監査ログの分だけ分かる |
| EphemeralStore（Redis） | フロー・レート制限・キャッシュ | 書き換えられないこと。認証と TLS をかけ、内部のネットワークに置く |
| KeyStore | 鍵 | 漏れないこと。KMS で包めば、ディスクとバックアップからは漏れない |

## 3. 攻撃する人と、対策

| 攻撃 | 対策 | design.md |
|---|---|---|
| 漏れたパスワードの流用、総当たり | 漏洩済みのパスワードを断る。接続元とログイン ID ごとのレート制限。`account_lockout`・`bot_protection`（既定オフ） | 4.1、11.17 |
| アカウントの有無を探る | 本人確認の前は同じ応答にし、応答時間に下限を置く | 4.9 |
| 偽のログイン画面 | passkey（オリジンに結び付く）。運営者の操作には passkey が必須。メールのコードと TOTP は中継される（4 章） | 9.4、4.11 |
| メールのコード・リンクの横取り | 要求した側だけが持つフロー ID と組にする。1 回限り、10 分、回数の上限 | 4.1 |
| 同じメールで先に・後から登録して乗っ取る | 未ログインではメールの一致で結び付けない。メールの追加には所有の確認が要る | 4.2 |
| 上流の IdP・メールを奪って運営者になる | 運営者は passkey が無いと管理 API を使えず、IdP やメールのセッションでは passkey を足せない | 4.11 |
| セッションの固定・盗用 | ログイン・step-up・Org の切り替えで ID を替える。`__Host-` の Cookie。失効は即時（遅れの上限つき）。`session_binding`（既定オフ） | 5.2、5.3 |
| CSRF、よその画面への埋め込み | `SameSite=Lax`、オリジンの確認、CSP の `frame-ancestors` | 5.2 |
| 認可コード・トークンの横取り | PKCE（S256）、戻り先の完全一致、コードは 1 回限りで、使い回しは出したトークンごと失効。DPoP・mTLS（既定オフ） | 5.1、5.5、5.11 |
| 認可要求の差し替え、IdP の取り違え | `state`・`nonce`・`iss`。PAR と FAPI 2.0（既定オフ） | 5.10、5.12 |
| ほかの Org・realm のデータを読む | 問い合わせはすべて realm で絞る。Org は認可で判定し、無いものと同じ応答にする | 11.1、4.5 |
| 権限を自分で広げる | 自分の持つ権限を超えるロールを渡せない。最後のオーナーは外せない | 4.11、4.10 |
| サーバーに社内のアドレスを叩かせる（SSRF） | 登録された URL への送信は、既定で公開のアドレスに限る | 5.6、6.7 |
| XML 署名の包み替え（SAML） | 署名を確かめた要素だけを読む。検証は goxmldsig | 13.2 |
| DB・バックアップの流出 | 個人情報はユーザーごとの鍵で暗号化し、鍵は別に置く。セッションとトークンはハッシュだけ | 9.5、5.2 |
| 監査ログの改ざん | HMAC のハッシュチェーン。外（SIEM）にも出す | 6.3 |
| 内部の人による代理ログインの悪用 | なりすましには理由を書いた依頼が要り、本人の承認の有無とともに記録する。トークンにも印が付く | 5.7 |
| 依存先・配布物の改ざん | govulncheck・CodeQL・OSV-Scanner、依存の版の固定、イメージの署名・SBOM・provenance | 13.4、13.8 |

## 4. 守れないもの

- **鍵を読める人、プロセスのメモリを読める人、サーバーの管理者**。個人情報を復号でき、偽のトークンを作れる
- **利用者の端末の乗っ取り**。ログインした後の Cookie を使われる。`session_binding` は気付く助けにとどまる
- **メールの受信箱を奪った人**。メールだけでログインできる設定なら、そのままログインできる。2 要素目か passkey を求めれば防げる
- **コードをその場で中継するフィッシング**。メールのコード・SMS・TOTP は防げない。防ぐには passkey を求める
- **連携先で盗まれたトークン**。送信者制約（DPoP・mTLS）を使わなければ、期限か失効まで使える。`jwt_access_tokens` では、失効が期限まで届かない連携先がありうる
- **大量の要求による停止**。レート制限はあるが、回線を埋める攻撃は前段（ロードバランサー、CDN）で防ぐ
- **DB を書き換えられる人**。監査ログの改ざんは鍵で分かるが、権限の付与などの書き換えそのものは防げない
- **消したユーザーの、古いバックアップ**。データ鍵は DB から消えるが、消す前のバックアップには残る（operations.md 2 章）

## 5. 不変条件

どの設定でも外せない約束と、それを守るテスト。`go run ./scripts/invariants` を CI で動かし、テストを消す・名前を変える・中身を変えると失敗する。
変えたときは、弱めていないことを確かめてから `-write` で [threat-model.sum](threat-model.sum) を作り直す。このファイルの差分は、レビューで必ず見る。

| 番号 | 不変条件 | テスト |
|---|---|---|
| I1 | 未ログインでメールが一致しても自動リンクしない（4.2） | `authn/oauth:TestNoAutoLinkByEmail` |
| I2 | 最後の認証手段・最後の確認済みメールは本人が削除できない（4.3） | `server/app:TestUnlinkLastMethod`、`server/app:TestPasskeyLastMethod`、`server/app:TestAddAndRemoveEmail` |
| I3 | 全ユーザーが確認済みのメールを 1 つ以上持つ（4.1） | `server/app:TestAddAndRemoveEmail`、`authn/account:TestCreateWithEmailConflictWritesNothing` |
| I4 | メールのコード・リンクは要求したフローの外で通らない。1 要素目がメールなら、メールのコードは 2 要素目にならない（4.1） | `authn/emailflow:TestCodeOnlyWorksInItsFlow`、`server/app:TestEmailIsNotASecondFactor` |
| I5 | 本人確認の前は、アカウントの有無や状態で応答・応答時間が変わらない（4.9） | `server/app:TestNothingRevealedBeforeProof`、`server/app:TestLoginResponseTimeFloor`、`authn/method/password:TestMissingAccountTakesAsLong`、`server/app:TestAccountLockoutPassword` |
| I6 | セッショントークンの秘密部分はログ・イベントに出ない（5.2） | `authn/session:TestSecretNotStoredOrLogged`、`server/app:TestSessionSecretNeverLogged` |
| I7 | ログイン・権限変更時にセッション ID が入れ替わる（5.2） | `authn/session:TestLoginReplacesSession`、`authn/session:TestRotate`、`server/app:TestCookieSessionRotates` |
| I8 | 無効化した認証情報・停止中・有効期間外の対象では認証できず、関連セッションも使えない（4.6〜4.8） | `authn/method/passkey:TestRevokedPasskey`、`server/app:TestPasskeyRegisterLoginRevoke`、`server/app:TestAdminSuspensions`、`server/app:TestAdminValidity`、`server/app:TestOperatorSuspendsOrg` |
| I9 | 変更がセッション検証に反映される遅れは上限を超えない（5.3） | `authn/session:TestRevocationReflectedWithinMaxDelay`、`server/app:TestAdminRevocationReflectedWithinMaxDelay` |
| I10 | 復旧専用のセッションでは認証手段の登録しかできない（4.12） | `server/app:TestRecoveryCodeFlow`、`server/app:TestEmailRecovery`、`server/app:TestAdminAPIRejectsRestrictedSession` |
| I11 | 共有 Org には常にオーナーがいる。個人ユーザーの退会は恒久的には妨げられない（4.10） | `authz/manage:TestLastOwner`、`authz/manage:TestLimitedOwnerIsNotTheLastOwner`、`server/app:TestLeaveOrg`、`server/app:TestAccountDeletion` |
| I12 | 削除したユーザーの個人情報はデータ鍵の削除後に復号できない（4.10） | `shared/pii:TestCryptoShredding`、`adapters/storage/sqlite:TestDataKeyBytesNotLeftOnDisk` |
| I13 | 別 realm のデータは返らない（12 章） | `adapters/storage/sqlite:TestQueriesAreBoundToRealm`、`adapters/storage/storagetest:testRealmIsolation`、`server/app:TestMultiRealm` |
| I14 | 内部 ID は Storage の外（API の応答、Cookie、トークン、通知、監査ログの外部出力）に出ない（ADR 0045） | `server/app:TestInternalIDsNeverLeave`、`server/app:TestInternalIDsNeverLeaveOAuthAndAdmin` |
| I15 | 扱えないフィーチャーのデータがあれば起動せず、判定は拒否に倒れる（11.11） | `server/app:TestStartupRejectsLedgerFeatureMissingFromBinary`、`shared/feature:TestRejectLedgerFeatureMissingFromBinary`、`shared/feature:TestRejectDataVersionMismatch`、`shared/feature:TestRejectUnknownState` |
| I16 | Org の設定はホスト先が許した範囲を超えて緩められない（2.8） | `shared/settings:TestHostRangeCannotBeExceeded`、`shared/settings:TestCheckOrg` |
