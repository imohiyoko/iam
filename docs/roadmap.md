# ロードマップ

各フェーズに「ゴール（1文）」「含むもの」「完了条件（テストで確かめられる形）」「含まないもの」を置く。完了条件を満たすまで次のフェーズに進まない。節番号は [design.md](design.md) を指す。

| フェーズ | ゴール |
|---|---|
| M0 土台 | 機能ゼロの IAM が起動し、以降の全機能が載る枠組みと安全装置が動く |
| M1 個人識別 | 1人のユーザーが登録・ログインでき、セッションを安全に扱える（Org なし） |
| M2 認証手段 | 1人が複数のメール・OAuth・passkey などを持ち、失っても戻れる |
| M3 Org | 個人 Org と共有 Org を持ち、ログインの手がかりで入る Org が切り替わる |
| M4 認可 | Org（または realm）の中で、誰が何をできるかを判定できる |
| M5 OIDC Provider | ほかのアプリが標準の OIDC でログインを任せられる |
| M6 本番運用 | ホスト先が本番で運用・監視・移行・構成変更できる |
| M7 拡張 | 必要になったフィーチャーを順に足す |
| M8 認証の土台 | 認証方式をプラグインで足せ、ポリシーを方式の強さ（AAL）で書ける |
| M9 認証方式の拡張 | 社内のディレクトリ・SaaS・企業の端末で使われる認証方式がすべて選べる |
| M10 エンタープライズの運用 | 運用者が管理 API だけでユーザー・Org・セッション・監査ログを調べて操作でき、役割ごとにプロセスを分けられる |
| M11 OAuth / OIDC とプロビジョニングの拡張 | 標準の OAuth / OIDC の拡張と SCIM を、既定オフのフィーチャーとしてすべて選べる |
| M12 認可の拡張 | 認可の標準 API と ReBAC・ポリシーが揃う |
| v1.0 | 外部の基準と第三者の監査で安全性を確かめた状態 |

---

## M0 土台

**ゴール**：機能ゼロの IAM が起動し、以降の全機能が載る枠組みと安全装置が動く。

### 含むもの

- リポジトリ構成とモジュール境界（2.2）。境界違反（コアから `adapters/` の import など）を CI で検出する
- ポートの定義：Storage、EphemeralStore、Notifier、KeyStore、Clock、EventSink（2.4）
- アダプタ：インメモリの参照実装、SQLite、ファイルの KeyStore、標準出力の EventSink、開発用 Notifier
- 契約テストの枠組み（`storagetest`）。realm の分離と並行性の検査の雛形（12章）
- フィーチャーの登録、起動時の組み立て、台帳（`installed_features`）と起動時チェック（11.11、11.12）
- 設定ファイルの読み込みと、ホスト → realm の設定の階層の土台（2.8）
- 暗号の土台：エンベロープ暗号化、ブラインドインデックス、ユーザーごとのデータ鍵（9.5）
- 監査ログ（ハッシュチェーン）と outbox（6章、2.4）。外部出力では個人情報を出さない（仮名化は M6）
- 主要操作（セッション検証、認可判定に使うクエリ）のベンチマークと、レイテンシの基準値の決定
- OpenAPI と oapi-codegen の雛形、sqlc と goose の雛形
- CI：`go test`、govulncheck、staticcheck、gosec。`SECURITY.md`

### 前提の検証（スパイク）

結果は ADR に記録する。

- zitadel/oidc の go-jose に `OpaqueSigner` で ML-DSA-65 を差し込み、ID トークンを署名・検証できるか
- jwx で `AKP` 鍵を含む JWKS を出力し、ほかの実装で読めるか
- SQLite で「件数の確認と追加」を同じトランザクションで並行に行っても、上限を超えないか
- Clock の偽の時計と、TTL 付きキャッシュの組み合わせで時刻の境界をテストできるか

### 完了条件

- [ ] `iam serve` が SQLite + インメモリで起動し、ヘルスチェックに応答する
- [ ] 台帳にあるがバイナリに無いフィーチャーのデータがあると、起動を拒否するテストが通る
- [ ] 契約テストが参照実装と SQLite の両方で通る
- [ ] データ鍵を消すと、そのユーザーの暗号化データが復号できなくなるテストが通る
- [ ] 監査ログの1件を書き換えると、チェーンの検証で検出できるテストが通る
- [ ] スパイク4件の結果が ADR になっている
- [ ] ベンチマークの基準値が決まり、CI で計測されている

### 含まないもの

ログインなどの利用者向けの機能。

---

## M1 個人識別（Org なし）

**ゴール**：1人のユーザーが登録・ログインでき、セッションを安全に扱える。

### 含むもの

- `users`、`user_emails`、`user_identities`、`sessions`（3.1）
- メールは1つ以上必須。確認の経路は `code`、`oauth_provider`、`admin`（4.1）
- メールコード / マジックリンク（要求したフローへの結び付け）（4.1）
- OAuth 1種（Google か GitHub）。認可コード + PKCE、TLS で直接受け取る ID トークン（9.4）
- セッション：公開 ID と秘密トークンの分離、Cookie、ID の入れ替え、寿命（ホストの設定のみ）（5.2、5.4）
- セッションの有効性のキャッシュと反映遅れの上限（5.3）
- 本人によるセッション一覧と失効
- 開示のルール（`authentication_failed` への統一）（4.9）
- 警告の枠組みとルール1〜2個（10章）
- Notifier の Webhook と `:claim`。claim 用の最小限のサービスアカウント（権限は固定）
- レートリミット（インメモリ）
- 最初の運営者を作る CLI、最低限の管理 API
- 最低限のホスト型ログイン画面

### 完了条件

- [x] E2E：OAuth で登録 → ログアウト → メールコードで再ログイン
- [x] E2E：`code` を無効にした構成（メールを送れない環境）で、OAuth と運営者による登録だけで運用できる
- [x] 不変条件のテスト：自動リンクしない、フロー外でコードが通らない、本人確認前の応答と応答時間が同じ、秘密トークンがログに出ない、ログイン時に ID が入れ替わる、確認済みメールが常に1つ以上ある
- [x] セッションの失効が、設定した上限の時間内に検証へ反映される

### 含まないもの

Org、passkey、TOTP、パスワード、認可、OIDC Provider としての機能。

---

## M2 認証手段

**ゴール**：1人が複数のメール・OAuth・passkey などを持ち、失っても戻れる。

### 含むもの

- 複数メール、複数 OAuth、連携と解除（ログイン済みからのみ）（4.2、4.3）
- passkey：ES256 / EdDSA、RP ID の設定、Related Origin Requests（9.4、2.5）。RS256 と警告は後回しにしてもよい
- TOTP、メール + パスワード（フィーチャー）、2段階認証の設定（4.1）
- リカバリーコードとアカウント復旧（4.12）。Org 管理者による復旧は Org 管理ユーザー（M7）と一緒に
- 認証情報の無効化（4.6）。連携先への Back-Channel Logout は M5 から
- ユーザーの停止（種別つき）と有効期間、時刻境界のイベント（4.7、4.8）

### 完了条件

- [x] 最後の認証手段・最後の確認済みメールを本人が消せない
- [x] 無効化した passkey の再登録が拒否される
- [x] 偽の時計で、予約した停止と有効期間の境界が時刻どおりに効く
- [x] 復旧専用のセッションで認証手段の登録以外が拒否される（復旧の完了とログアウトは使える。ADR 0054）
- [x] 無効化した認証情報で作られたセッションが使えなくなる

### 含まないもの

Org、認可。

---

## M3 Org

**ゴール**：個人 Org と共有 Org を持ち、ログインの手がかりで入る Org が切り替わる。

### 含むもの

- Org フィーチャー、個人 Org の自動作成、共有 Org、`org_role`（11.13、4.11）
- 招待（メールの結び付け）、Membership ごとのメール（4.4）
- Org の決定と切り替え（手がかり、ID の入れ替え、step-up）（4.4）
- Org と Membership の停止・有効期間（4.7、4.8）
- 退会、アカウント削除（猶予期間、crypto-shredding、legal hold）、Org の削除（4.10）
- realm の運営者ロールと `org_role` の権限（4.11）。M4 までは**暫定の固定権限**で実装し、M4 で authz のロールに置き換える
- 設定の階層の Org 段（寿命・警告のアクションなど）（2.8、5.4。ADR 0062）
- 後から Org を有効にする準備処理（11.13）

### 完了条件

- [x] 仕事用メールでログインすると会社の Org に入る。passkey の既定 Org も効く
- [x] Org の管理者から、結び付けたメール以外が見えない（連携先は M5 の完了条件）
- [x] 最後のオーナーは抜けられない。個人ユーザーの退会は Org の設定で止められない
- [x] 削除後、監査ログに残った個人情報が復号できない
- [x] Org をオフにした構成で M1・M2 の E2E がそのまま通る

### 含まないもの

Group とロールによる認可（`org_role` の固定の権限のみ）、Quota、Org 専用 SSO。

---

## M4 認可

**ゴール**：Org（または realm）の中で、誰が何をできるかを判定できる。

### 含むもの

- `groups`、`group_members`、`roles`、`role_permissions`、`role_bindings`（3.2）
- `check` API、リソース単位の権限、判定結果のキャッシュ（4.5、11.5）
- 管理 API を authz で保護し、運営者ロール・Org ロールを既定のロールとして完成させる（4.11）

### 完了条件

- [x] Org オン（Org 範囲）とオフ（realm 範囲）の両方で判定が正しい
- [x] ロール・所属の変更が、上限の時間内に判定へ反映される
- [x] `check` のレイテンシが M0 で決めた基準を満たす（ベンチマーク）
- [x] 権限のない管理操作が `permission_denied` で拒否される

### 含まないもの

Group のネスト、Org 階層（M7）。

---

## M5 OIDC Provider

**ゴール**：ほかのアプリが標準の OIDC でログインを任せられる。

### 含むもの

- zitadel/oidc の OP、ファーストパーティのクライアント登録（5.5）
- ID トークン（ML-DSA-65 / ES256 をクライアントごとに）、JWKS（9.3）
- 不透明なアクセストークンとイントロスペクション、リフレッシュのローテーションと再利用検知（5.1）
- Back-Channel Logout（`sid`）（5.2）
- 公開 API の CORS・CSRF の仕上げ

### 完了条件

- [x] [適合性メモ](oidc-conformance.md)の観点を自動テストで確認し、既知の差異（RS256 なし、PKCE 必須、`query` 以外の
  response_mode・request・claims・profile などのスコープ・同意画面・動的登録・offline_access を扱わない）を文書化する
- [x] 停止・無効化がイントロスペクションの結果に上限の時間内で反映される
- [x] ML-DSA と ES256 の両方の RP で E2E が通る
- [x] 連携先から、Membership に結び付けたメール以外が見えない

### 含まないもの

サードパーティへの開放、動的クライアント登録。

---

## M6 本番運用

**ゴール**：ホスト先が本番で運用・監視・移行・構成変更できる。

### 含むもの

- Org のログインポリシー（`require_passkey`、`membership_email_domain`、`ip_allowlist`）（4.4）
- Quota（11.14）
- SIEM 向けの出力（syslog、OTLP、Webhook、OCSF、仮名化）（6.3）
- 保持期間の処理（監査ログの切り詰めとチェックポイント、IP の切り詰め）、メールの最小化モード（6.5、9.6）
- PostgreSQL と Redis のアダプタ、`iam storage export / import`（2.4）
- `iam build`、`iam features plan / enable / disable`、公式イメージ（全部入り・最小構成）と署名・SBOM（11.11、11.12、13.8）
- 運用文書（鍵のバックアップ、アップグレード、障害時の手順）（[operations.md](operations.md)）

### 完了条件

- [x] E2E が2構成（SQLite + インメモリ、PostgreSQL + Redis）で通る
- [x] SQLite から PostgreSQL への移行の E2E が通る
- [x] 各フィーチャーの、データがある状態での有効化・無効化のテストが通る
- [x] Quota の時刻つき判定（期間が重ならない人の枠の共有、将来の減少）のテストが並行実行でも通る
- [ ] OpenID Foundation の適合試験（Basic OP 相当）に、[適合性メモ](oidc-conformance.md)の既知の差異以外で合格
  （手元と CI では、既知の差異だけになった。残りは、公開した環境で実行し、結果を適合性メモに追記すること）

---

## M7 拡張

必要になったものから順に足す（順不同）。各フィーチャーは追加時にゴールと完了条件を書き足す。

- サービスアカウント（汎用）、複数 realm（M7 の最後に回す。方式は、1つの App のままリクエストごとに realm を決める形にする。
  realm を実行中に追加でき、接続・キャッシュ・配信の処理を全 realm で共有できるため）

### サービスアカウント（汎用。ADR 0074）

**ゴール**：配信用以外の機械の主体が、ロールの付与に従って管理 API を使える。

- [x] 管理 API で作成・一覧・削除し、認証情報（API キー・client_secret・private_key_jwt）を足し・無効化できる
- [x] client credentials（client_secret_basic / post、ES256・EdDSA・ML-DSA-65 の client assertion）で短命のトークンを発行する。jti の再利用を拒否する
- [x] 停止・有効期間・削除・Org の停止が、発行済みのトークンにも次の要求から効く
- [x] フィーチャーをオフにしても配信用は使え、無効化で汎用のものだけを片付ける
- Org 管理ユーザー、ドメインの所有証明、Org 専用 SSO（SAML / OIDC）

### ドメインの所有証明（ADR 0075）

**ゴール**：Org が DNS の TXT でドメインの所有を証明し、証明済みのドメインを realm で1つの Org だけが持つ。

- [x] Org の owner が公開 API でドメインを登録・一覧・証明・削除できる（個人 Org は不可、1 Org に 20 まで）
- [x] TXT が無い・DNS の障害・別の Org が証明済み、をそれぞれ区別して返す
- [x] フィーチャーの無効化でドメインを片付ける

### Org 管理ユーザー（ADR 0076）

**ゴール**：Org が、証明済みドメインのアドレスを使う人のアカウントを、本人の同意を得て所有する。

- [x] Org の owner が求め、本人が受け入れる・断る。Org が手放す・除名すると個人ユーザーに戻る
- [x] 管理ユーザーはその Org を抜けられず、自分でアカウントを消せない
- [x] 招待から新しく登録した人を最初から管理ユーザーにする。管理する Org に入れなければログインできない（停止・ログインポリシー）
- [x] Org の owner が管理ユーザーのアカウントを消せる（本人は取り消せない）

### Org 専用 SSO（ADR 0077）

**ゴール**：Org が自社の IdP（OIDC）で、証明済みドメインのメンバーをログイン・登録させる。

- [x] Org の owner が公開 API で OIDC の connection を登録・一覧・削除できる（戻り先は固定、1 Org に 5 まで）
- [x] その Org の管理ユーザーだけがログイン・連携でき、未登録なら証明済みドメインのアドレスで管理ユーザーとして作る
- [x] トークンエンドポイントは公開のアドレスに限る（SSRF）
- [x] ログインポリシー `require_sso`、ドメインから connection を探す口
- [x] フィーチャーの無効化・Org の削除で connection を片付ける
- SAML（Org 専用 SSO）

### Org 階層（ADR 0078）

**ゴール**：親 Org の管理者とロールが、子孫の Org の範囲の判定に効く。

- [x] 運営者が親を設定・外せる（循環の禁止、5 段まで、個人 Org は対象外）
- [x] 祖先の付与と org_role が、祖先の使える所属を持つ間、使える子の Org の判定に効く
- [x] 祖先の一覧を書き込み時に計算する（SQL は閉包テーブル）
- [x] Org の削除で子を根にし、フィーチャーの無効化で親子関係を外す
- Org の owner による親の設定（公開 API）

### Group のネスト（ADR 0079）

**ゴール**：Group を Group に入れ、含む Group のロールを入れた Group の所属に効かせる。

- [x] 同じ範囲の Group を Group の所属にできる（循環の禁止、5 段まで）
- [x] 含む Group の一覧を書き込み時に計算し、判定は1回の問い合わせで集める
- [x] Group の削除・所属の変更で計算し直し、フィーチャーの無効化で Group としての所属を外す

### カスタム属性（ADR 0080）

**ゴール**：realm ごとにユーザーの属性を定義し、運営者・本人が書き、連携先がトークンで受け取れる。

- [x] 運営者が型・検証・本人による編集可否・トークンへの掲載・暗号化の有無を定義できる
- [x] 運営者が値を読み書きし、本人は編集できる属性だけを書ける。誤りがあれば何も書かない
- [x] スコープ `attributes` の ID トークン・UserInfo に、掲載する属性だけを載せる
- [x] 暗号化する属性はユーザーのデータ鍵で暗号化し、ユーザーの消去で値を消す。フィーチャーの無効化で値と定義を消す

### フロー フック（ADR 0081）

**ゴール**：登録・ログイン・退会・トークンの発行に、ホスト先の判定とクレームを足せる。

- [x] `pre_registration`・`post_authentication`・`pre_membership_end`・`pre_token` を Go の実装か Webhook（署名付き）で呼ぶ
- [x] フックごとのタイムアウト（5 秒まで）と fail-closed / fail-open
- [x] 止めたときは理由のコードを返し、何も書かない。`pre_token` は IAM が決めるクレームを上書きできない

### アカウント統合（ADR 0082）

**ゴール**：同じ人の2つのアカウントを、両方の所有を証明して1つにできる。

- [x] 統合元で発行した1回限りのトークンを、統合先で使う（どちらも直近の本人確認）
- [x] メール・外部 ID・passkey・TOTP・パスワード・ロールの付与・Group の所属・属性の値・Membership を移す
- [x] 統合元の個人 Org は残し、統合先を owner にした新しい Org に中身（ロールの付与を除く）を移す
- [x] 統合元は merged になり、セッションと連携先の認可を失効し、`user.merged` を出す
- Org 管理ユーザーの統合（Org の許可）、運営者による統合

### 複数 realm（ADR 0083）

**ゴール**：1つのインスタンスで、互いに独立したユーザー集合を実行中に足せる。

- [x] ホスト名か `/realms/{slug}` で realm を決め、realm ごとのサービスの組に渡す。既定の realm は今までどおり root で動く
- [x] 管理 API で realm を作り・変え、最初の運営者を作れる。他のインスタンスにも反映する
- [x] realm ごとの設定・issuer・署名鍵・passkey の RP・Cookie。同じメールでも realm ごとに別のユーザー
- [x] 予約の処理・保持期間の掃除・Back-Channel Logout は全 realm で共有し、出来事の realm で動く
- realm の削除、realm ごとのセキュリティの階層
- 管理画面（design.md 1章では当面やらないとしている。必要になったら検討）

### 管理 API の一覧・取得・検索（ADR 0097。M10 エンタープライズの運用）

**ゴール**：運営者が管理 API だけでユーザー・Org・セッション・付与と所属・connection・署名鍵を調べ、メールを扱える。

- [x] ユーザーの一覧と検索（メールの完全一致、外部 ID、状態、Org、作成の時刻）と詳細。カーソルのページング
- [x] メールアドレスは `include_pii` と `pii:read` のときだけ復号し、`user.pii_read` を監査ログに残す
- [x] Org の一覧と検索（名前の前方一致、親、種類、状態）
- [x] ユーザーのセッションの一覧と全セッションの失効（認証情報は残す）
- [x] ユーザーとサービスアカウントのロールの付与と Group の所属の逆引き、ユーザーの Membership の一覧
- [x] IdP 接続の一覧・取得・変更・削除（使っている外部 ID があれば既定で断る）、署名鍵の一覧
- [x] 運営者によるメールの追加（確認の経路 `admin`）・削除・primary の変更（outranks と、最後の確認済みメールの不変条件）
- [x] 読み取りの権限を運営者ロールに足す。realm を越えない（契約テストの分離の検査）
- 監査ログの照会 API、運営者による Org への追加

---

## M8〜M12 全部入り（ADR 0089）

範囲は [scope.md](scope.md)。新しいフィーチャーはすべて既定オフにする。認証を最優先にし、M8・M9 を先に進める。
各フェーズは、着手するときにゴールと完了条件を書き足す。

### M8 認証の土台

- 認証方式のプラグイン（ADR 0090）：`Authenticator` のポート、`authn_credentials`、汎用の HTTP、外部 Authenticator のアダプタ
- 既存の方式（passkey・TOTP・パスワード・メール・ログインリンク・OAuth）を 1 方式ずつ移す
- `acr` と AAL、step-up（RFC 9470）、Org のログインポリシーと `acr_values` を強さで書く
- RP-Initiated Logout、Front-Channel Logout（下）

#### RP-Initiated Logout と Front-Channel Logout（ADR 0094）

**ゴール**：連携先の画面でのログアウトで IAM のセッションも終わり、同じブラウザのほかの連携先にも知らせる。

- [x] `end_session_endpoint`（GET と POST）。`id_token_hint`（期限切れも可。署名・`iss`・`aud` を確かめる）、`client_id`、
  登録と完全一致の `post_logout_redirect_uri`、`state`、`ui_locales`、`logout_hint`
- [x] `id_token_hint` がセッションと合わない・無いときはホスト型の確認の画面（1回限り・同じセッションだけ・同一オリジン）
- [x] セッションの失効で Back-Channel Logout を送り、完了の画面で `frontchannel_logout_uri` を iframe で開く（`iss`・`sid`、CSP）
- [x] 連携先の登録と Discovery、フィーチャーの無効化で登録を外す、複数 realm、標準の RP（zitadel/oidc）での E2E
- OpenID Connect Session Management（`check_session_iframe`）

#### 認証方式のプラグインの土台（ADR 0090、0092）

**ゴール**：認証方式を `authn/method/<name>` と `features/<name>` だけで足せる。

- [x] ポート `Authenticator` と、汎用の認証情報 `authn_credentials`（暗号化したデータ、検索キーのブラインドインデックス、比較と交換の更新）を全部の Storage に持つ
- [x] 方式の登録と、フィーチャーが動いているときだけ使う仕組み。フローの状態はコアが封をして預かり、1回限りで回数に上限を置く
- [x] 汎用の HTTP（1要素目・2要素目・登録・無効化）。2要素目は制限つきのセッション（ADR 0050）につなぐ
- [x] 汎用の認証情報を、本人と運営者の一覧・無効化、消去、統合、フィーチャーの無効化、書き出しと読み込みで扱う
- [x] HOTP（RFC 4226。フィーチャー `hotp`）：look-ahead と再同期、同時の使用の拒否、RFC のテストベクタ
- [ ] 外部 Authenticator のアダプタ（HTTP・gRPC）
- [x] TOTP とパスワードを `authn/method/totp`・`authn/method/password` に移し、`authn_credentials` に置く（ADR 0101）。
  完了の条件：方式専用の表の行（無効化したものも）が起動で移り、台帳に記録され、移す前のバイナリが起動を拒む。汎用のパスと方式専用の
  パスが同じ処理で動き、amr・AAL・acr と既存のテストが変わらない。パスワードのハッシュを直列のトランザクションの外で計算する。
  メモリ・SQLite・PostgreSQL で移行に使う Storage の操作の契約テストが通る
- [x] passkey を `authn/method/passkey` に移し、`authn_credentials` に置く（ADR 0106）。
  完了の条件：方式専用の表の行（無効化したものも）と無効化した credential ID が起動で移り、台帳に記録され、移す前のバイナリが起動を拒む。
  無効化した credential ID はユーザーの消去の後も再登録できない。方式専用のパス（ログイン・2要素目・登録・名前の変更・既定の Org）と
  汎用のパスが同じ処理で動き、amr・AAL・attestation のポリシー（ADR 0096）と監査ログの種類、既存のテストが変わらない。チャレンジは
  1 回限り。保存したデータ・入力・フローの状態の読み取りにファジングのテストがある。メモリ・SQLite・PostgreSQL で契約テストが通る
- [x] 方式専用の古い表（`authn_totp_credentials`・`authn_password_credentials`・`authn_passkeys`・`authn_revoked_passkey_credentials`）と、
  その Repository・起動時の移行（`MigrateLegacy`・`MigratePasskeys`）・台帳の `migration:` の扱い・移す前の ID（`psk_`・`otp_`・`pwd_`）の分岐を消す
  （ADR 0101・0106。未公開のため互換を持たない）。完了の条件：表を消すマイグレーション（SQLite 00060・00061、PostgreSQL 00043・00044）が
  あり、Storage のポートとすべてのアダプタから古い Repository が無くなり、契約テストと既存のテストが通る
- [ ] 方式のペイロードの JSON Schema と OpenAPI の `oneOf`、ホスト型のログイン画面への表示

#### acr・AAL と step-up（ADR 0093）

**ゴール**：ポリシーと条件を認証の強さ（AAL）で書け、足りなければ連携先と API が step-up を求められる。

- [x] amr から AAL（SP 800-63B）を求める対応表。amr の値ごとに引け、方式の宣言（ADR 0090）に置き換えられる
- [x] `acr` を ID トークン・UserInfo・イントロスペクションに載せ、Discovery に `acr_values_supported`
- [x] authorize の `acr_values` と `claims` の `id_token.acr`。満たさなければログインへ回し、届かなければ `unmet_authentication_requirements`
- [x] 判定の API の `step_up` と、公開 API の本人の重要な操作の RFC 9470 の `WWW-Authenticate`（本文は変えない）
- [x] 条件の言語の `aal_at_least` と、Org のログインポリシーの `min_aal`
- [x] フィーチャー `acr`（既定オフ）。オフなら今の動作と同じ
- AAL3 と `phrh`（attestation で鍵がハードウェアにあると確かめる方式。ADR 0090 の方式の宣言で足す）、メールのコードと TOTP の区別

### M9 認証方式の拡張

- 外部 IdP：SAML 2.0（Org 専用 SSO と realm の connection）、WS-Federation
- ディレクトリ：LDAP / AD のバインド認証と同期、Kerberos / SPNEGO
- 方式：WebAuthn の attestation と AAGUID の許可リスト、HOTP、SMS・音声、プッシュ、X.509・スマートカード、Verifiable Credentials（OpenID4VP）
- Verifiable Credentials の発行（OpenID4VCI。下記）
- リスクに応じた追加認証、新しい端末の検知、ボット対策、アカウント単位のロックアウト（下記）
- Device Authorization Grant（下記）、本人の Personal Access Token（下記）、CIBA（下記）

#### Device Authorization Grant（ADR 0095）

**ゴール**：入力の限られた端末（テレビ・CLI など）の連携先が、RFC 8628 で本人にログインを任せられる。

- [x] フィーチャー `device_flow`（既定オフ）。オフなら Discovery・エンドポイント・管理 API に何も出さない
- [x] 連携先ごとに許し、許した連携先だけが device_authorization と device_code の grant を使える（公開クライアントも可）
- [x] device_code は 256 bit、user_code は子音 8 桁。状態は EphemeralStore に封をして置き、user_code と承認は1回だけ使える
- [x] 本人はホスト型の画面でログインし、連携先の名前・コード・スコープを見て許可か拒否を選ぶ（CSRF を拒む。照合の回数に上限）
- [x] `authorization_pending`・`slow_down`（間隔を延ばす）・`access_denied`・`expired_token`。承認の後は認可コードフローと同じトークン
- [x] 監査ログ（承認・拒否・発行）、フィーチャーの無効化で連携先の許可を外す、標準の RP（zitadel/oidc の rp）での E2E
- 端末の名前や場所を確認の画面に出す、承認の通知

#### SMS・音声の OTP とプッシュの承認（ADR 0104）

**ゴール**：SMS・音声のコードと、本人の端末へのプッシュ（番号の照合付き）を2要素目に使える。どちらも既定オフで、送信はアダプタが行う。

- [x] フィーチャー `sms_otp`・`push_auth`（既定オフ）。方式は `authn/method/sms`・`authn/method/push` で、認証情報は `authn_credentials`（新しい表なし）
- [x] 送信のポート `SMSSender`・`PushSender` とアダプタ（`dev`、Twilio の SMS・音声、署名付きの Webhook）。トランザクションの確定の後に送り、失敗は `503`。フィーチャーが動いていて送信のアダプタが無ければ起動しない
- [x] 方式のポートの拡張：送信、方式の監査ログ、別の経路からの応答（`:callback` と `202 pending`）、起動時の設定（`methods.<方式>`）、方式と realm に閉じた EphemeralStore
- [x] SMS：E.164 と国番号の許可リスト、登録時の確認、コードは HMAC だけを持ち 1 回限りで最後に送ったものだけ有効、期限、ユーザー・番号・接続元ごとの送信の上限と送り直しの間隔
- [x] SMS は制限付きの認証器：amr は `sms`・`tel`、登録の応答の `restricted`、realm の `disabled_methods`、Org のログインポリシーの `deny_restricted_authenticators`
- [x] プッシュ：端末の鍵（P-256・Ed25519）の登録と所持の証明、番号の照合、署名した承認・拒否、期限、拒否・番号の違いは失敗、チャレンジの数と拒否の数の上限（プッシュ疲れ）、宛先の更新
- [x] 公開鍵の解析と署名の確認・端末からの要求・電話番号の正規化にファジングのテストがある。全部の Storage で契約テストが通る
- ホスト型のログイン画面への表示、FCM・APNs への直接の送信のアダプタ、プッシュを1要素目（パスワードなしのログイン）にする

#### 外部 IdP としての SAML 2.0（ADR 0098）

- [x] Org の owner と運営者が、IdP のメタデータ（XML か URL）から SAML の connection を登録できる。URL の取得は公開のアドレスに限る
- [x] SP のメタデータを公開し、AuthnRequest（HTTP-Redirect、ECDSA-SHA256 の署名は任意）を送り、ACS（HTTP-POST）で応答を受ける
- [x] 署名を確かめた Assertion だけを受ける。XML Signature Wrapping・コメントの挿入・複数の Assertion・SHA-1・暗号化された Assertion を拒むテストがある
- [x] Audience・Recipient・Destination・InResponseTo（フローに結び付けて 1 回だけ）・時刻（Clock）・Assertion の ID の再利用を確かめる
- [x] ログイン・登録・連携は Org 専用 SSO の OIDC と同じ（管理ユーザーだけ、証明済みドメイン、`require_sso`）
- [x] 応答の検証と IdP のメタデータの解析にファジングのテストがある
- [x] フィーチャー `saml`（既定オフ）。無効化で connection を消し、外部 ID を無効化する
- [ ] Single Logout、暗号化された Assertion、メタデータの定期的な取り直し

#### LDAP / Active Directory（ADR 0102）

**ゴール**：社内のディレクトリのパスワードでログインでき、ディレクトリから消えた人は iam でも止まり、ディレクトリのグループが Group に写る。

- [x] Org の owner と運営者が LDAP の connection を登録できる。`ldaps://` か StartTLS が必須（平文の bind・検索をしない）、CA と SPKI のピン、
  サービスアカウントのパスワードは封をして置き API で返さない。Org 専用の connection は公開のアドレスにだけつなぐ
- [x] サービスアカウントで探し（名前はエスケープ、ちょうど 1 件）、見つけた DN と本人のパスワードで bind する。空のパスワードはディレクトリに送らない。
  名前ごとの回数の上限、ディレクトリの障害は 503
- [x] ログイン・登録・連携は Org 専用 SSO の OIDC と同じ（管理ユーザーだけ、証明済みドメイン、`trust_email`）。外部 ID は `entryUUID` / `objectGUID`、AD の無効のアカウントを拒む
- [x] 同期：ページングで全件を読み、消えた・無効の人を利用停止（セッションを終える）、戻れば解く。大量の停止の安全装置、件数の上限、インスタンスをまたいで 1 回
- [x] 同期：`memberOf` から Group を作りメンバーをそろえる。同期が作った Group だけを扱い、既存の同名の Group は取り込まない
- [x] 同じプロセスの偽物のディレクトリでのテスト、絞り込みの組み立てと属性の解釈のファジング、監査ログ
- [x] フィーチャー `ldap`（既定オフ）。無効化で connection を消し、外部 ID を無効化し、同期の Group の対応を消す
- [ ] ホスト型のログイン画面、ネストしたグループと AD のプライマリーグループ、Org の owner からの今すぐの同期とサービスアカウントの切り替え
- [x] Kerberos / SPNEGO（下記。ADR 0107）

#### X.509 のクライアント証明書・スマートカード（ADR 0103）

**ゴール**：PIV・CAC・社内の CA のクライアント証明書で、realm ごとの方針に従ってログインと 2要素目ができる。

- [x] フィーチャー `x509`（既定オフ）。方式は `authn/method/x509`。設定（`methods.x509.realms.<slug>`）の無い realm では動かない
- [x] 証明書は mTLS の専用の待ち受け（方式のパスだけを通す）か、`proxies` に書いたプロキシからの要求のヘッダーでだけ受ける。それ以外のヘッダーは読まずに消すテストがある
- [x] realm のトラストアンカーへの連鎖・期限・鍵用途・拡張鍵用途（clientAuth を明示）・鍵の強さを確かめ、拒むテストがある
- [x] OCSP と CRL（署名・対象・鮮度）、キャッシュ、既定で fail-closed（`fail_open` でも失効は拒む）。中間 CA の失効も確かめる。確かめは Storage のトランザクションの外（ログインの完了と登録の始め。ADR 0101）
- [x] 指紋・SAN の UPN・SAN のメール・主体の DN で、本人が登録した認証情報（検索キーのブラインドインデックス。インデックス鍵の切り替えに追従）を引く。本人による登録と無効化
- [x] ハードウェアの CA の証明書だけが `sc`（PIN の保証で `pin`・`mfa`）を出し AAL3 に届く。それ以外は `pop` で AAL2 まで。同じ認証情報を 2 要素に数えない
- [x] SAN の UPN とプロキシのヘッダーの解析にファジングのテストがある
- [ ] ホスト型のログイン画面、運営者による証明書の登録、確認済みのメールでの自動の結び付け、OCSP の nonce・デルタ CRL

#### Verifiable Credentials の検証者（OpenID4VP。ADR 0108）

**ゴール**：EUDI Wallet などのウォレットの資格情報（SD-JWT VC）を提示させて、realm ごとの信じる発行者に従ってログイン・2要素目・本人の結び付けができる。

- [x] フィーチャー `openid4vp`（既定オフ）。方式は `authn/method/openid4vp`。設定（`methods.openid4vp.realms.<slug>`）の無い realm では動かず、設定の誤りは起動を止める
- [x] OpenID4VP 1.0 の要求：`response_type=vp_token`・`direct_post`・DCQL（1 つの資格情報、必要な `claims`）。クライアント ID の接頭辞は `redirect_uri`（値で渡す）と `x509_san_dns`・`x509_hash`（ES256 で署名した要求のオブジェクトを `request_uri` で渡す）
- [x] 同じ端末（`response_code` を `redirect_uri` で返し、`complete` で照合）と別の端末（`202 pending`）。登録の完了も `202 pending` を返せる（汎用の変更）
- [x] 方式のエンドポイント（`port.EndpointAuthenticator`。`/v1/login/methods/{method}/endpoints/{endpoint}`）。フォームの本文の上限、CSRF の外、レートリミット、監査ログ
- [x] SD-JWT VC の確かめ：alg の許可リスト、発行者（JWKS か x5c とトラストアンカー）、`typ`・`vct`・時刻、開示の処理（RFC 9901 7.1。重複・上書き・指されない開示・予約の名前を拒む）、key binding（`cnf.jwk`・`aud`・`nonce`・`sd_hash`・`iat`）は必須。`status` は既定で拒む。拒むテストがある
- [x] 結び付け：`subject_claim` の値（発行者・path と合わせたブラインドインデックス）で本人が登録したものを引く。発行者の `link_by_email` で確認済みのメールの本人に結び付ける。`attributes` を確かめた属性として暗号化して持ち、ログインのたびに置き換える
- [x] 確かめた値は、フローの状態にだけある鍵で暗号化して EphemeralStore に置き、1 回だけ受け取れる。トランザクション・要求のオブジェクトも 1 回限りか期限つき
- [x] SD-JWT の解析・開示の処理と `vp_token` の解析にファジングのテストがある。全部の Storage で動く（新しい表なし。`authn_credentials`）
- [ ] mdoc（ISO/IEC 18013-5）、Digital Credentials API、`direct_post.jwt`、Token Status List による失効の確認、JWT VC Issuer Metadata・信頼リストの読み込み、確かめた属性の ID トークン・カスタム属性への反映、ホスト型のログイン画面

#### WebAuthn の attestation と AAGUID の許可リスト（ADR 0096）

**ゴール**：企業が承認した認証器だけで passkey を登録・ログインさせられる。

- [x] フィーチャー `passkey_attestation`（既定オフ）。登録で attestation を求める（既定 `none`、`direct` / `enterprise` は設定）
- [x] packed・tpm・android-key・apple・fido-u2f の署名を go-webauthn で確かめ、MDS3 と設定の信頼の起点まで連なりをたどる
- [x] MDS3 の BLOB をポート `FIDOMetadataSource`（`file` / `http`）から読み、署名を確かめ、バックグラウンドで読み直す。ホットパスは外部を呼ばない
- [x] realm と Org の段の認証器のポリシー（許可・拒否の AAGUID、認定レベルの下限、attestation の要否）。登録・ログイン・2要素目・Org の入場で判定する
- [x] 拒否はコードだけ返し、AAGUID と判定を監査ログに残す。管理 API の passkey の一覧に AAGUID と認証器の名前を出す
- [x] 既存の passkey は自己申告の AAGUID で判定し、`require_attestation` では登録し直しを求める。無効化でポリシーを片付ける
- MDS の BLOB の永続化（再起動の直後に取得できないときの備え）、ポリシーに外れた既存の passkey の一覧と通知

#### ログインの守り：ロックアウト・端末・リスク・ボット対策（ADR 0105）

**ゴール**：接続元を変えた総当たりをアカウント単位で止め、知らない端末や場所からのログインを本人に知らせてポリシーで step-up を
求められ、ボットには人の確認を求められる。どれも既定オフで、アカウントの有無を漏らさない。

- [x] フィーチャー `account_lockout`：ログイン ID で本人を決める1要素目（パスワードなど）はメールアドレスのブラインドインデックス、
  2要素目はユーザーごとに、接続元を問わず失敗を数え（方式専用のパスと汎用のパスで同じ）、待ち時間を倍々にかけ、しきい値でロックする（続けてロックされるたびに長く）。無いアドレスも同じ応答（`429`）
- [x] ロックを監査ログ `account.locked` に残し、運営者が `GET /v1/admin/users/{id}/lockout` で見て `POST …:unlock` で解ける（`account.unlocked`）
- [x] フィーチャー `device_recognition`：`__Host-` の HttpOnly の Cookie（256 bit の乱数）で端末を覚え、記録は暗号化してブラインドインデックスで引く
- [x] 前に端末を持っていたユーザーの新しい端末からのログインを、ID だけの通知 `new_device_login` と警告 `new_device` で知らせる
- [x] 本人が `GET /v1/me/devices` で端末を見て `DELETE /v1/me/devices/{id}` で忘れられる。統合・消去・フィーチャーの無効化で片付ける
- [x] フィーチャー `login_risk`：新しい端末・確かめていない端末・新しい国と ASN・impossible travel をリスク `device`・`ip` の点数にし、
  条件 `risk_at_most` と `aal_at_least` の組み合わせで step-up（ADR 0093）を求められる。GeoIP はポート（CSV のアダプタ `static`）
- [x] フィーチャー `bot_protection`：ポート `BotVerifier`（汎用の siteverify の HTTP と開発用のアダプタ）。ログインと復旧の入口で、
  いつも（`always`）か接続元の失敗が続いた後（`suspicious`）に `IAM-Bot-Token` を求め、確かめられなければ `403`（fail closed）
- [x] memory・SQLite・PostgreSQL の契約テスト、GeoIP の CSV の解析のファジング、HTTP の通しのテスト
- [x] フィーチャー `session_binding`（ADR 0128）：ログインの後に同じセッションが別の端末の Cookie・User-Agent・国・ASN から
  使われる、短い時間にネットワークを渡り歩くことを見つけ、`session.anomaly_detected` に残し、リスクの引き上げ（step-up）・
  系列の失効・本人への通知 `suspicious_session` を兆候ごとに選べる。ユーザーが普段使う接続元（CIDR・ASN・国）とブラウザの種類の
  一覧を育て、一覧に無いものを `unfamiliar_network`・`unfamiliar_browser` にする。運営者は一覧を API で見る
- [x] フィーチャー `access_history`（ADR 0132）：本人に見せるアクセス履歴（ログイン・サービスの利用・運営者のなりすまし・兆候）を
  監査ログから非同期に作り、地域・回線・ブラウザ・系列・端末付きで `GET /v1/me/access-history` に出す。GeoIP の CSV に地域と事業者の列
- [x] 本人の履歴の画面 `/account/`（imohiyoko-ui で作り、ビルドして埋め込む。ADR 0144）。今も有効なログインの行から、ログアウトさせるか「自分ではない」と報告でき（ADR 0133）、締め出した端末を解ける
- サービスからページ・機能の単位の利用を取り込む API、運営者の照会の API、週ごとのまとめの通知（ADR 0132 の後続）
- [x] 運営者の画面のログイン（フィーチャー `admin_console`、ADR 0145）：管理のリスナーの `/console/` を標準の OIDC クライアント（BFF）にし、管理 API に向けた DPoP のトークンで中継する
- [x] 運営者の画面の各画面（imohiyoko-ui で作る。ADR 0144）：ユーザー、監査ログ、Org、OIDC の連携先と使える人の絞り込み、ロールと付与
- 運営者の画面の残り：Group、connection、SAML・WS-Federation の連携先、サービスアカウント
- [x] フィーチャー `takeover_response`（ADR 0133）：セッションに端末と系列の始まりを持たせ、本人の一覧に出す。自分より先に
  始まった系列の失効には、その時点で持っていた認証手段を求める（乗っ取った人が後から足した手段で本人を切れない）
- [x] 「自分ではない」の報告：系列の失効と、その端末をアカウントに限った締め出し（期限・解除のリンク・運営者の解除）
- [x] 見直し：報告した系列が始まってから足された認証手段・メール・外部 ID・PAT・offline access をまとめて戻す
- ホスト型のログイン画面の CAPTCHA のウィジェット、MaxMind の mmdb の GeoIP のアダプタ、ロックの本人への通知
- 普段の接続元の一覧をログインのリスク（`login_risk`）の材料にする。本人が自分の一覧を見る API
- `session.anomaly_detected` を SSF の CAEP（`session-revoked`・`credential-change` など）に対応付けて連携先に送る

#### Kerberos / SPNEGO（ADR 0107）

**ゴール**：AD に参加した端末の利用者が、パスワードを打たずに HTTP の Negotiate（RFC 4559）でログインでき、プリンシパルが
realm ごとの規則で iam のユーザーに結び付く。

- [x] フィーチャー `kerberos`（既定オフ）。方式は `authn/method/kerberos`。設定（`methods.kerberos.realms.<slug>`）の無い realm では動かない。
  keytab・サービスのプリンシパル・受け付ける realm・結び付けの誤りは起動を止める
- [x] `Authorization: Negotiate` は汎用のログインの完了と登録のパスでだけ読み、どのパスでもヘッダーを消す（Cookie のセッションを妨げない）。
  トークンが無ければ 401 と `WWW-Authenticate: Negotiate` を返し、回数にも失敗の監査ログにも数えないテストがある
- [x] SPNEGO と GSS-API のトークンから AP-REQ だけを取り出し（NTLM・KRB-ERROR・Kerberos が先頭でない `MechTypes` を拒む）、AES だけ
  （RC4 は設定で明示）、宛先のサービス、期限、認証子の本人、時刻のずれ、受け付ける realm、要素が 1 つの名前、インスタンスをまたぐ再送を
  確かめ、拒むテストがある
- [x] 結び付けは本人の登録（`enrollment`）・確認済みのメール（`email`）・LDAP の connection の外部 ID（`ldap`）。引き直して付け替えに追従し、
  ディレクトリの障害は 503。同じプロセスの KDC の代わり（keytab から本物と同じチケットを作る）と偽物のディレクトリでの通しのテストがある
- [x] amr は `wia`（外部 ID と同じ分類の分からない 1 要素。AAL1）。1要素目だけ
- [x] トークンの解析と確かめ、ヘッダーの解析にファジングのテストがある
- [ ] ホスト型のログイン画面（開いたときに Negotiate を試す）、keytab の再読み込み、PAC のグループ、相互認証、カスタム属性での結び付け
#### 本人の Personal Access Token（ADR 0109）

**ゴール**：人が CLI やスクリプトから自分として API を呼べ、トークンごとに使える権限を本人の権限の内側に絞れる。漏れたトークンは見つけやすく、DB が漏れても秘密は戻せない。

- [x] フィーチャー `personal_access_tokens`（既定オフ）。オフなら API は 404、PAT の形のトークンはどの経路でも通らない
- [x] 本人が作る（直近の認証が要る）・一覧・取り消しができる。トークンは作ったときに 1 回だけ返し、DB には秘密の SHA-256 だけを持つ
- [x] 接頭辞 `iampat_`・固定の長さ・検査の文字（CRC32）で秘密の走査に引っかかる。トークンの解析にファジングのテストがある
- [x] スコープは権限の名前で、判定と `Holds` で本人の権限を絞るだけ（本人が持たない権限は効かない）
- [x] 管理 API の Bearer、判定の API の `access_token`、イントロスペクションで受け付ける。公開 API では受け付けない
- [x] 使うたびに取り消し・期限・本人の停止（作成から）・realm の今のポリシーを確かめ、最後に使った時刻を残す
- [x] realm のポリシー（寿命の上限・許すスコープ・期限の要否。ホスト先の上限の内）とユーザーごとの数の上限
- [x] 運営者の一覧と取り消し、侵害時の一括の無効化・消去・統合で片付け、監査ログ、無効化で全部消す。全部の Storage で契約テストが通る
- 監査ログの行為者にトークン ID を載せる、連携先（`aud`）に結び付けた PAT、期限切れのトークンの自動の削除、期限前の通知
#### WS-Federation のパッシブ要求者プロファイル（iam が IdP。ADR 0110）

**ゴール**：WS-Federation しか持たない RP（ECDSA の署名を読めるもの）が、ADFS の代わりに iam でサインインできる。

- [x] フィーチャー `wsfed`（既定オフ）。実装は `authn/wsfed`。オフならエンドポイントは 404、管理 API は `404 wsfed_disabled`
- [x] 管理 API（`/v1/admin/wsfed/relying-parties`、`clients:manage`）で realm ごとに RP を登録できる：`wtrealm`、`wreply` の許可リスト、
  クレームの対応（`user_id`・確認済みの `email`・`org_id`・`amr`・カスタム属性）、トークンの種類（SAML 1.1 / 2.0）、有効期間
- [x] `wa=wsignin1.0`：知らない `wtrealm`・登録と完全一致でない `wreply`・応えられない引数（`wreq`・`wauth` など）・重ねた引数を
  RP に戻さずに 400 で拒むテストがある。ログインしていなければ要求を封をして預け、ログイン画面から戻って RP の登録を確かめ直す。`wfresh` を守る
- [x] SAML 1.1 / 2.0 の bearer の Assertion（Audience は `wtrealm`、主体は公開のユーザー ID）を RSTR に入れ、realm の ES256 の鍵で
  XML 署名（ECDSA-SHA256、Exclusive C14N、署名の値は `r||s`）する。goxmldsig の検証で通り、書き換えると通らないテストがある
- [x] `/FederationMetadata/2007-06/FederationMetadata.xml`（署名付き）。鍵ごとの証明書を置いて同じものを返し、鍵の切り替えの後も退役した鍵の証明書を載せる
- [x] `wa=wsignout1.0`：登録済みの `wtrealm` と `wreply` のときだけセッションを終えて戻す
- [x] 監査ログ（`wsfed.token_issued`・`wsfed.signed_out`・RP の作成・変更・削除）、無効化で RP と証明書を消す、
  memory・SQLite・PostgreSQL の契約テスト、要求の引数と登録の入力のファジング
- ほかの RP へのサインアウトの伝播（`wsignoutcleanup1.0`）、
  `wreq` のクレームの要求、暗号化したトークン、RP のメタデータからの登録

#### CIBA（ADR 0114）

**ゴール**：機密の連携先（コールセンター・店頭の端末など）が、本人をブラウザに送らずに、本人の手元の端末（プッシュの承認）か
本人の API での承認でトークンを受け取れる（OpenID Connect CIBA Core 1.0 の poll・ping）。

- [x] フィーチャー `ciba`（既定オフ）。オフなら Discovery・エンドポイント・本人の API・管理 API に何も出さず、CIBA の grant は `unsupported_grant_type`
- [x] 連携先ごとの登録（`backchannel_token_delivery_mode` の poll・ping、ping の通知先）。機密の連携先だけ、push モードは拒む
- [x] `POST /oauth2/bc-authorize`：`login_hint`（確認済みのメール・公開 ID）と `id_token_hint`（この連携先の ID トークン）のちょうど1つ、
  `binding_message`、`client_notification_token`、`requested_expiry`、`acr_values`。誤りは `invalid_request`・`invalid_scope`・
  `invalid_binding_message`・`unknown_user_id`、接続元と連携先ごとの回数の上限
- [x] `auth_req_id` は 256 bit。状態は EphemeralStore に封をして置き、判断は1回だけ（プッシュと本人の API が同時でも）。
  `authorization_pending`・`slow_down`（Device Authorization Grant と同じ関数）・`access_denied`・`expired_token`・`invalid_grant`
- [x] 本人の端末：プッシュの方式（ADR 0104）に CIBA のチャレンジ（番号の代わりに binding_message と連携先の名前。端末は `context` で取る）
  を足し、承認は CIBA 用のセッション（`amr: [swk]`、本人のセッションの一覧に出て失効できる）の系列に結び付ける
- [x] 本人の API：`/v1/me/backchannel-requests` の一覧・承認・拒否。今のセッションの系列に結び付け、Org が使えない・acr を満たさなければ拒否
- [x] ping の通知（Bearer の `client_notification_token`、転送を追わない、5 秒）、監査ログ（要求・承認・拒否・発行）、無効化で登録を外す、
  memory・SQLite・PostgreSQL の契約テスト、要求の値の検査と端末の要求のファジング
- push モード、`login_hint_token`・署名した要求（JAR）、`user_code`、ping の通知の再送、ホスト型の承認の画面、FAPI-CIBA

#### SAML 2.0 の IdP（ADR 0115）

**ゴール**：SAML の SP（ECDSA の署名を読めるもの）が、ADFS・Okta などの代わりに iam でサインインでき、SP からのログアウトで iam のセッションも終わる。

- [x] フィーチャー `saml_idp`（既定オフ）。実装は `authn/samlidp`。オフならエンドポイントは 404、管理 API は `404 saml_idp_disabled`
- [x] 管理 API（`/v1/admin/saml/service-providers`、`clients:manage`）で realm ごとに SP を登録できる：Entity ID、ACS（HTTP-POST、番号・既定）、
  SLO、SP の署名の証明書と署名の必須、暗号化の証明書、NameID の形式と出どころ、属性の対応、Assertion・Response の署名、IdP-initiated の許可、有効期間
- [x] AuthnRequest を HTTP-Redirect と HTTP-POST で受ける。知らない SP・登録と完全一致でない ACS・確かめられない署名（鍵違い・書き換え・SHA-1・
  必須なのに無い）・Destination の違い・古い要求・同じ ID の再利用を、SP に戻さずに 400 で拒むテストがある
- [x] XML Signature Wrapping（同じ ID の外側の書き換え、外側の署名が中を指す、外側に署名が無い）を拒むテストがある。コメント・DOCTYPE も拒む
- [x] ForceAuthn・IsPassive（NoPassive）・RequestedAuthnContext（acr に対応させ、満たさなければ step-up、届かなければ NoAuthnContext）を守るテストがある
- [x] Assertion（bearer。Audience・Recipient・InResponseTo・SessionIndex・AuthnContextClassRef）を realm の ES256 の鍵で XML 署名し、iam の SAML の SP の
  検証（ADR 0098）に通るテストがある。Response の署名、AES-128-GCM と RSA-OAEP の暗号化、transient の NameID、IdP-initiated（SP ごとの opt-in）
- [x] Single Logout：署名した LogoutRequest の本人のセッションを失効させ、署名した LogoutResponse（HTTP-Redirect・HTTP-POST）を返す。署名の無いもの・
  別の本人のものではセッションを終えないテストがある
- [x] `/saml/idp/metadata`（署名付き）。鍵ごとの証明書を置いて同じものを返す
- [x] 監査ログ（`saml_idp.assertion_issued`・`saml_idp.logged_out`・SP の作成・変更・削除）、無効化で SP と証明書を消す、memory・SQLite・PostgreSQL の
  契約テスト、AuthnRequest・HTTP-Redirect のクエリ・LogoutRequest のファジング
- ほかの SP への SLO の伝播と IdP から始める SLO、HTTP-Artifact、SP のメタデータからの登録、
  `pre_token` フックでの属性、Scoping（IdP のプロキシ）

#### OpenID4VCI の発行者（ADR 0119）

**ゴール**：本人が iam のアカウントの属性を SD-JWT VC としてウォレットに受け取り、OpenID4VP の検証者（iam 自身を含む）に提示でき、失効も伝わる。

- [x] フィーチャー `openid4vci`（既定オフ）。実装は `authn/vci`。オフならエンドポイントと本人の API は 404、管理 API は `404 openid4vci_disabled`、
  Pre-Authorized Code の grant は `unsupported_grant_type`
- [x] 管理 API（`/v1/admin/vci/credential-configurations`、`clients:manage`）で realm ごとに定義を置ける：`dc+sd-jwt`、vct、表示、クレームの対応
  （プロフィール・属性・定数）、選択的開示と必須、有効期間、tx_code の必須、scope。`mso_mdoc` は `400 unsupported_format`（mdoc は後続）
- [x] `/.well-known/openid-credential-issuer`（パスのある issuer は RFC 8414 と同じ形でも）と `/.well-known/jwt-vc-issuer`
- [x] 本人が直近の本人確認のあと申し出（値と参照の URI）を作り、Pre-Authorized Code（任意の tx_code）で引き換えられる。同じコードの 2 度目・
  誤った・無い tx_code・5 回の誤りのあと・期限の過ぎたコードを拒むテストがある
- [x] 定義の scope で Authorization Code Flow（`openid` 無し、ID トークン無し）から発行でき、認可していない定義は `credential_request_denied`
- [x] nonce エンドポイントと credential エンドポイント。proof の誤った nonce・使った nonce・違う aud・古い iat・違う iss・知らない定義・不正な要求を
  拒むテストがある
- [x] 資格情報は realm の ES256 の鍵で署名し、`cnf` で holder の鍵に結び付け、SD-JWT VC の検証（key binding 付き）に通るテストがある
- [x] Token Status List で失効させ（本人・運営者・アカウントの削除）、status list token に出るテストがある
- [x] 監査ログ、無効化で定義と記録を消す、memory・SQLite・PostgreSQL の契約テスト、proof と credential の要求のファジング
- mdoc（`mso_mdoc`）、`authorization_details` と `credential_identifier`、資格情報の応答の暗号化、署名したメタデータ、遅延発行（deferred）、
  バッチ発行、key attestation、停止の status への反映、ネストしたクレームの開示
#### Shared Signals Framework（CAEP・RISC。ADR 0118）

**ゴール**：連携先が iam のセッションの失効・停止・認証情報の変化を SET ですぐに知れ、外の IdP・EDR の知らせで、運営者が許した範囲だけ iam のセッションを止められる。

- [x] フィーチャー `ssf_transmitter`（前提は `resource_indicators`・`service_accounts`。止まっていれば API はトークンを受けない）と `ssf_receiver`（どちらも既定オフ）。オフならエンドポイントは 404、
  管理 API は `404 ssf_transmitter_disabled`・`ssf_receiver_disabled`
- [x] `/.well-known/ssf-configuration`、ストリームの作成・取得・変更・置き換え・削除、状態、対象の追加と削除、検証のイベント。受信側は `<issuer>/ssf` に
  向けたスコープ `ssf` のサービスアカウントのトークンだけで呼べ、ほかの受信側のストリームは見えないテストがある
- [x] 監査ログを outbox にして、CAEP の session-revoked・credential-change・assurance-level-change・device-compliance-change と、RISC の
  account-disabled・account-purged・credential-compromise・sessions-revoked を、対象と求めたイベントで絞って realm の鍵で署名した SET で送る
- [x] push（RFC 8935。公開のアドレスだけ、400 は送り直さない、ほかは倍々で送り直し同じ jti）と poll（RFC 8936。ack・setErrs・maxEvents）。
  paused・disabled の扱いのテストがある
- [x] 受信側：送信側の登録（JWKS か jwks_uri、aud、許す動作）と push の受け口。署名の違い・aud の違い・iss の違い・古い iat・同じ jti・
  知らない対象・alg none・Bearer の違いを拒むか動かさないテストがある
- [x] 許した動作だけ（セッションの失効・パスワードの無効化・停止・端末の準拠状態の記録）を行い、初めて処理した SET を監査ログに残す（同じ jti の2度目は残さない）
- [x] 端末の準拠状態をユーザーと端末ごとに置き、古い知らせで上書きしない
- [x] SET の読み取りのファジング、memory・SQLite・PostgreSQL の契約テスト、無効化でストリーム・送信側の登録・端末の状態を消す
- 長いポーリング、`account-enabled`、端末の準拠状態をログインの判定（条件・risk）に使う、iam から外の送信側にストリームを作る、
  受け口の `jwks_uri` の鍵の事前の取得

### M10 エンタープライズの運用

- [x] 管理 API の一覧・取得・検索（ユーザー、Org、セッション、付与と所属の逆引き、connections、署名鍵）、管理者によるメールの操作（ADR 0097）
- [x] 規約の版と本人の同意の記録（`terms`、既定オフ。ADR 0158）。版は変えられず、同意は今の版にだけ・本人だけが記録でき、オフなら API が 404 のテストがある
- [x] 本人のデータの書き出し（`data_export`、既定オフ。ADR 0160）。直近の本人確認を求め、`GET /v1/me/…` のすべてに「入れる」か「入れない理由」があることを確かめるテストがある
- 運営者による Org への追加
- [x] 監査ログの照会 API、イベントの Webhook の購読の API（ADR 0100）
  - [x] 運営者が期間・種類・主体・対象・Org・結果で監査ログを絞り込み、カーソルでページを送れる。保持期間で消えたイベントは出ない
  - [x] IP と User-Agent の全文の復号は `audit:read_client_data` を持つときだけ。照会と復号は `audit.read` として監査ログに残る
  - [x] ログインの系列の ID（`sid`）で、認証から操作、ログアウト・期限切れまでを 1 本でたどれる。系列の終わりは 1 回だけ残る（ADR 0136）
  - [x] 呼び出し元の `traceparent` の trace-id を監査ログ・アプリケーションログ・OTLP・外への呼び出しに引き継ぎ、照会で絞れる。公開 API では既定で引き継がない（ADR 0140）
  - [x] seq の範囲でチェーンを検証でき、書き換えた位置と理由を返す
  - [x] Org の管理者は自分の Org のイベントだけを、運営者・ほかの Org の情報と IP・User-Agent を外して読める（`org_audit_log`、既定オフ）
  - [x] realm ごとに Webhook の購読を管理 API で作り・変え・消し、テスト送信できる。署名の鍵は 1 度だけ返す（`event_subscriptions`、既定オフ）
  - [x] 購読は監査ログを outbox にして少なくとも 1 回送り、失敗すれば間を空けて送り直す。公開のアドレス以外には送らない
- 初回のログインで前の基盤に問い合わせる段階的な移行（一括インポートは ADR 0154 で済み）、運営者のなりすまし（記録付き）
- 役割ごとのプロセス（ADR 0091）と、`org`・`authz`・`authz-manage` を分けるための依存の整理
- [x] クラウド KMS・Vault で包んだ鍵の KeyStore（ADR 0155）
- [x] 保存先・Redis・送信待ち・定期の処理・5xx の障害に気付けるメトリクスを専用の待ち受けに出す（ADR 0157）
- トレース（span）の出力、PKCS#11 の HSM の KeyStore、Helm チャート
- Org ごとのブランディングとカスタムドメイン、委任管理、管理画面

### M11 OAuth / OIDC とプロビジョニングの拡張

- RS256、JWT のアクセストークン、`offline_access`、`profile` などのスコープ、`claims`、`form_post`、JAR、PAR
- サードパーティの連携先、同意画面、動的クライアント登録、本人による許可の一覧と取り消し
- SAML 2.0 IdP、Token Exchange、CIBA（M9 で poll・ping。ADR 0114）、DPoP、mTLS、FAPI 2.0、RFC 8414・9728
- サービスアカウントの自前の API 向けトークン（RFC 8707）、Workload Identity Federation
- ロール・Group のクレーム、Shared Signals（CAEP・RISC。M9 で送信側と受信側。ADR 0118）
- SCIM 2.0（サーバーは ADR 0137。クライアントは後続）

#### SCIM 2.0 のサーバー（ADR 0137）

**ゴール**：Org の人事システムが、従業員の入社・異動・退職を、その Org の中だけに反映できる。

- [x] フィーチャー `scim`（既定オフ）。`/scim/v2` の Users・Groups と発見用のリソース。オフなら 404
- [x] 呼び出し元は Org のサービスアカウントと権限 `org:provision`。別の Org の人と Group が見えず、変えられず、所属に入れられないテストがある
- [x] 入社 → 異動 → 退職で `authz:check` の結果が変わるテストがある
- [x] 証明していないドメインのアドレスと、ほかの人のアドレスを断る。管理者の停止・Group・所属に触れないテストがある
- [x] 権限の昇格と owner の締め出しを防ぐテスト、memory・SQLite・PostgreSQL の契約テスト、本文とフィルターの解析のファジング
- SCIM のクライアント、`userName` の変更、Bulk

#### RS256 の ID トークン（ADR 0122）

**ゴール**：RS256 しか確かめない RP が、既定を変えずに連携先ごとの選択でつながる。

- [x] フィーチャー `rs256`（既定オフ）。オンなら realm ごとに RSA 3072 の鍵を作り、JWKS（`alg: RS256`）と Discovery に載せ、起動で警告を出す
- [x] 連携先の `id_token_signed_response_alg: RS256` と、署名鍵のローテーションの `RS256`。オフなら拒むテストがある
- [x] RS256 しか確かめない標準の RP（zitadel/oidc）が、本物の HTTPS で認可コードとリフレッシュの ID トークンを検証できる
- [x] 無効化で連携先を ES256 に戻し、RS256 の鍵を退役させる
- SAML の IdP・WS-Federation の RSA-SHA256、PS256

#### JWT のアクセストークン（ADR 0123）

**ゴール**：イントロスペクションを呼べないリソースサーバー（API ゲートウェイなど）が、JWKS だけでアクセストークンを確かめられる。

- [x] フィーチャー `jwt_access_tokens`（既定オフ）と連携先ごとの `jwt_access_tokens`。オフなら登録を拒み、JWT の形のトークンを受けないテストがある
- [x] RFC 9068 の形（`typ: at+jwt`、`iss`・`sub`・`aud`・`client_id`・`jti`・`scope`・`cnf` ほか）。標準のライブラリ（jwx）が JWKS で確かめられる
- [x] トークンの行を残し、UserInfo・イントロスペクション・失効・リフレッシュが JWT でも今までどおり効く。書き換えた JWT は通らない
- [x] 無効化で連携先の設定を外す。memory・SQLite・PostgreSQL の契約テスト
- Token Exchange のトークンの JWT（`act`）

#### SAML の IdP・WS-Federation の RSA-SHA256（ADR 0125）

**ゴール**：RSA-SHA256 しか確かめない SAML の SP（古い SaaS）と WS-Federation の RP（.NET Framework の WIF）が、既定を変えずにつながる。

- [x] SP・RP の `signing_alg`（`ES256` 既定・`RS256`）。フィーチャー `rs256` がオフなら `RS256` を拒み、メタデータに RSA の証明書を出さないテストがある
- [x] `RS256` の SP に Response・Assertion・HTTP-Redirect の LogoutResponse を RSA-SHA256 で署名し、SP の側の検証（authn/saml）が RSA の証明書で通る
- [x] `RS256` の RP に SAML 1.1・2.0 の Assertion を RSA-SHA256 で署名し、標準の XML 署名の検証（goxmldsig）が通る。メタデータに両方の証明書を載せる
- [x] 無効化で SP・RP を ES256 に戻してから RSA の鍵を退役させる。memory・SQLite・PostgreSQL の契約テスト

#### 標準クレーム（ADR 0127）

**ゴール**：`profile`・`phone`・`address` を求める RP が、realm で定義した属性から標準クレームを受け取れる。

- [x] フィーチャー `standard_claims`（既定オフ、`custom_attributes` に依存）。オフなら `claim` を置けず、Discovery に出さないテストがある
- [x] 属性の定義の `claim`（名前と型を確かめ、realm で 1 つ）。スコープごとに ID トークン・UserInfo に載せ、address はまとめる
- [x] 無効化で `claim` を外す。memory・SQLite・PostgreSQL の契約テスト
- `claims` パラメーター（OIDC Core 5.5）

#### `offline_access`（ADR 0126）

**ゴール**：本人がいない間に動く連携先（同期・バックアップ・モバイル）が、ログアウトの後も使い続けられる。

- [x] フィーチャー `offline_access`（既定オフ）。オフなら連携先に置けず、スコープを求めてもふつうの認可、Discovery に出さないテストがある
- [x] 連携先に許した認可はログアウト・セッションの期限で失効せず、運営者の失効・停止・連携先の許可の取り消しでは失効する
- [x] 無操作の期限（使うたびに延びる）と認可の寿命。本人の一覧と取り消し
- [x] 無効化で連携先の設定を外し、Offline の認可を消す。memory・SQLite・PostgreSQL の契約テスト

#### `form_post` の応答（ADR 0124）

**ゴール**：`response_mode=form_post` を前提にする RP（ASP.NET など）が、既定を変えずにつながる。

- [x] フィーチャー `form_post`（既定オフ）。オフなら Discovery に出さず、`query` で返し、画面は 404 のテストがある
- [x] 応答を 1 回限り・1 分で預け、自動 POST の画面で redirect_uri に返す。別のセッションでは開けず、2 回目は開けない
- [x] エラーの応答（`prompt=none`）も同じ画面で返す。CSP の `form-action` を redirect_uri のオリジンに限る
- `fragment`、JAR（RFC 9101）、JARM

#### Token Exchange・なりすまし（ADR 0099）

**ゴール**：連携先が本人のトークンを、行為者付きで範囲を絞ったトークンに替えられる。運営者は記録と通知付きで本人として動ける。

- [x] token エンドポイントで RFC 8693 の交換を受け、`act` 付きの不透明なアクセストークンを出す（`audience`・`resource`、スコープは縮めるだけ）
- [x] 連携先ごとの許可（aud・元の連携先・なりすまし）を管理 API で置く。既定は何も許さない
- [x] 交換したトークンは元の認可とログインの系列に結び付き、元の失効・ログアウトですぐ使えなくなる。イントロスペクションに `act` を出す
- [x] なりすましは権限 `users:impersonate`・outranks・step-up・レートリミットを満たしたときだけ。短い寿命、監査ログ、本人への通知
- [x] Discovery の `grant_types_supported` に載せ、フィーチャーの無効化で許可と交換の認可を片付ける
- [x] なりすましの依頼と許諾（ADR 0135）：承認済みで期限内の依頼があるときだけなりすませる。本人の承認（既定）と、設定で開ける
  本人の許諾なしの運営者の承認（必須数は設定。0 も可）。代理する時間は設定と連携先ごとに変えられ、取り消しは発行済みのトークンにも
  すぐ効く。本人は自分あての依頼を見て承認・拒否・取り消しでき、本人の許諾なしの依頼は通知を期限つきで保留できる

#### PAR・メタデータ・自前の API に向けたトークン（ADR 0112）

**ゴール**：認可要求をバックチャネルで送らせられ、OAuth のクライアントが AS とリソースを見つけられる。ホスト先は自分の API に
`aud` とスコープを付けたトークンを、人と機械の両方に出せる。

- [x] フィーチャー `par`（既定オフ）。`POST /oauth2/par` が token エンドポイントと同じ連携先の認証と authorize と同じ確かめの後に
  `request_uri` を返し、authorize は預けたパラメーターだけを 1 回だけ使う。別の連携先・期限切れ・使用済みを拒むテストがある
- [x] 連携先と realm（設定ファイルを含む）の単位で PAR を必須にでき、PAR を通らない認可要求を戻り先に転送せずに拒む。Discovery に載せる
- [x] `/.well-known/oauth-authorization-server`（RFC 8414）と `/.well-known/oauth-protected-resource`（RFC 9728）。パスのある issuer の
  差し込み、UserInfo の `401` の `resource_metadata`
- [x] フィーチャー `resource_indicators`（既定オフ）。管理 API でリソース（URI・スコープ・許す連携先とサービスアカウント）を登録する
- [x] 認可コードフローの `resource`（1 つ）で `aud` がリソースの URI になり、token エンドポイント・リフレッシュでは同じ resource だけを受ける。
  許していない連携先・知らないリソース・2 つ以上は `invalid_target`
- [x] サービスアカウントの `POST /v1/admin/token` の `resource` と `scope`。そのトークンは管理 API では使えず、イントロスペクションで `aud` とスコープを返す
- [x] リソースの削除・許可の取り消し・無効化が発行済みのトークンにも次の検証から効く。memory・SQLite・PostgreSQL の契約テスト
- [x] イントロスペクションの `principal_type` とサービスアカウントの `amr`・`auth_time`、フィーチャー `api_key_introspection`（既定オフ）、
  リソースの `introspection_clients`（ADR 0120）
- Device Authorization Grant の `resource`、1 つの認可で複数のリソース、主体ごとのスコープの絞り込み、`/oauth2/token` での client credentials

#### 送信者制約トークン（ADR 0113）

**ゴール**：漏れたトークンを、連携先の鍵（DPoP）か証明書（mTLS）が無ければ使えないようにできる。

- [x] フィーチャー `dpop`・`mtls_client_auth`（既定オフ）。オフなら Discovery・連携先の設定に出さず、結び付けたトークンは通さない（fail-closed）
- [x] token エンドポイントで DPoP の証明を確かめ（`typ`・`alg`・公開鍵・署名・`htm`・`htu`・`iat`・`jti` の再送）、アクセストークンに `jkt` を
  結び付けて `token_type: DPoP` を返す。公開クライアントのリフレッシュトークンも結び付け、別の鍵・証明の無いリフレッシュを拒むテストがある
- [x] `DPoP-Nonce` の nonce（`use_dpop_nonce`）、`dpop_bound_access_tokens`、認可要求の `dpop_jkt`、Discovery の `dpop_signing_alg_values_supported`
- [x] `tls_client_auth`（CA までの連鎖と DN・SAN の照合）と `self_signed_tls_client_auth`（JWKS の鍵）の連携先の認証。証明書は ADR 0103 の
  専用の待ち受けかプロキシのヘッダーで受け、`tls_client_certificate_bound_access_tokens` の連携先のトークンを `x5t#S256` に結び付ける
- [x] イントロスペクションの `cnf`。UserInfo と管理 API（サービスアカウントのトークン）は結び付けたトークンに同じ鍵の証明・同じ証明書を求め、
  Bearer での提示・別の鍵・`ath` の無い証明・再送を拒むテストがある
- [x] Token Exchange は結び付けた subject_token・actor_token に同じ鍵・証明書を求める。Device Authorization Grant・CIBA も結び付ける
- [x] PAR の要求の DPoP の証明か本文の `dpop_jkt` で認可コードを鍵に結び付ける。自前の API に向けたトークン（認可コードフロー・
  リフレッシュ・サービスアカウントの `resource`）も結び付け、イントロスペクションが `aud` と `cnf` を返すテストがある
- [x] 無効化で連携先の設定と結び付けたトークンを消す。memory・SQLite・PostgreSQL の契約テスト、証明の解析のファジング（`FuzzParse`）
- 連携先の証明書の失効（OCSP・CRL）の確かめ、realm ごとの CA、JWT のアクセストークンの `cnf` クレーム

#### FAPI 2.0 Security Profile（ADR 0117）

**ゴール**：金融・公共の API の連携先に、FAPI 2.0 Security Profile の求めるもの（PAR・送信者制約・機密の連携先・決まったアルゴリズム・
短い認可コード・認可応答の `iss`）を、連携先か realm の設定 1 つで強いられる。

- [x] フィーチャー `fapi2`（既定オフ）。連携先と realm（設定ファイルを含む）の `fapi2_security_profile`。`fapi2`・`par` と、`dpop` か
  `mtls_client_auth` のどれかが止まっていれば、連携先にも realm にも入れられないテストがある
- [x] 連携先の条件（機密の連携先の認証、送信者制約、ES256 の ID トークン、https の戻り先、Device Authorization Grant なし、JWKS の鍵の種類）を
  1 つずつ欠いた登録を拒むテストがある。realm で強いると、書かない連携先にも求める
- [x] PAR + DPoP + private_key_jwt（PS256）の正常系、PAR を通らない認可要求・RS256 の client assertion・ES384 の DPoP の証明・証明の無い
  交換・60 秒を過ぎた認可コードを拒むテストがある。リフレッシュトークンをローテーションせず、同じものを続けて使える
- [x] 認可応答（成功、iam のエラー、op のエラー）の `iss`（RFC 9207）と Discovery の `authorization_response_iss_parameter_supported`。
  realm で強いれば Discovery は強いる認証方式・アルゴリズムだけ
- [x] 後から条件が崩れた連携先（送信者制約の無効化など）は認証で拒む（fail-closed）。監査ログ、無効化で設定を外す、
  memory・SQLite・PostgreSQL の契約テスト
- FAPI 2.0 Message Signing（JAR・JARM・HTTP Message Signatures）、FAPI-CIBA、PS256 の ID トークン（RS256 のフィーチャーの後）
- [x] OpenID Foundation の適合試験（FAPI 2.0 Security Profile Final。`private_key_jwt` と DPoP）の実行と[既知の差異](oidc-conformance.md)の記録
#### Workload Identity Federation（ADR 0116）

**ゴール**：CI・Kubernetes・クラウドのワークロードが、秘密を置かずに基盤の JWT をサービスアカウントのトークンに替えられる。

- [x] フィーチャー `workload_identity`（既定オフ。`service_accounts` に依存）。オフなら交換は `unsupported_grant_type`、管理 API は 404
- [x] 管理 API で発行者（issuer・aud・固定の JWKS か jwks_uri か Discovery・alg・寿命の上限・停止）と結び付け（サービスアカウントと条件）を置く。
  結び付けは outranks を満たすときだけ作れるテストがある
- [x] `POST /v1/admin/token` の RFC 8693 の交換。違う aud・違う issuer・期限切れ・未来の iat・寿命の超過・条件に合わない・alg none・HS256・
  署名を外した・書き換えた・知らない鍵・`jti` の再送・クライアントの認証の併用を拒むテストがある
- [x] JWKS は https・公開のアドレスだけ・転送なし・大きさの上限で取得し、キャッシュと発行者ごとの取得の回数の上限を持つ。ループバックにつながないテストがある
- [x] 発行したトークンに `resource`・`scope`（RFC 8707）と DPoP が効く。結び付けの削除・発行者の停止で発行済みのトークンが使えなくなるテストがある
- [x] 監査ログ（発行者・結び付けの作成・変更・削除、`service_account.token_issued`、署名を確かめた後の拒否）、無効化で発行者・結び付け・
  発行したトークンを消す、memory・SQLite・PostgreSQL の契約テスト、条件と JSON Pointer の解析のファジング
- X.509-SVID（SPIFFE）、否定や OR を含む条件、Org の管理者による結び付け、JWKS の取得の失敗時に古い鍵を使う選択

### M12 認可の拡張

- 一括判定、権限の一覧、OpenID AuthZEN、ReBAC、ポリシー言語

#### 時限付きの付与（ADR 0138）

**ゴール**：業務委託・代理・監査人などの権限が、人が消し忘れても期限で効かなくなる。

- [x] ロールの付与と Group の所属に `valid_from`・`valid_until`。キャッシュの間でも、境界の時刻どおりに判定が変わるテストがある
- [x] 期限が来た行を消して `role.binding_expired`・`group.member_expired` を監査ログに 1 回残すテストがある
- [x] 期限付きで持つ権限を、期限を越えて渡せないテストと、期限付きの付与だけを残して最後の `realm:owner` を外せないテストがある

#### アクセスの棚卸し（ADR 0139）

**ゴール**：Org の管理者が、だれがどの権限を持つかを定期的に見直し、その記録を残せる。

- [x] フィーチャー `access_review`（既定オフ）。始めたときの付与と Group の所属の写しを 1 件ずつ「残す・外す」。期限までに見直されなかったものの扱いを Org が選ぶ
- [x] ほかの Org と realm の範囲の付与が出ず、ほかの Org の棚卸しが見えず、決められないテストがある
- [x] 1 件ずつなら外せない付与を、棚卸しでも、期限の後始末でも外せないテストがある
- 定期の自動開始、見直す人の割り当て、`org_role` の見直し、realm の範囲（運営者のロール）の棚卸し

#### Org の管理者によるサービスアカウントの管理（ADR 0141）

**ゴール**：Org が自分のシステムをつなぐ認証情報を、運営者を通さずに作り、入れ替え、止められる。

- [x] フィーチャー `org_service_accounts`（既定オフ）。公開 API の一覧・作成・削除・認証情報・停止。数の上限と直近の本人確認
- [x] ほかの Org と realm のサービスアカウントが見えず、変えられないテストがある
- [x] 運営者が開いていないリソースのトークンを取れないテストと、Org の停止・削除で発行済みのトークンが使えなくなるテストがある
- [x] 自分が持たない権限のサービスアカウントを、止まっている間も扱えないテストがある
- [x] 管理 API を外に出さないホスト先のための、公開の側のトークンの入口（フィーチャー `public_client_credentials`。ADR 0146）

#### 認可要求の `org`（ADR 0142）

**ゴール**：複数の Org に所属する人が、業務サービスの画面から、使う Org を選べる。

- [x] 認可要求と PAR の `org`。2 つの Org に所属する人が、それぞれの `org_id` のトークンを得るテストがある
- [x] 所属していない・停止中・存在しない Org が、同じ応答になるテストがある
- [x] 認可要求がセッションの active な Org を替えないテストと、向けた Org の寿命でトークンが切れるテストがある
- Device Authorization Grant と CIBA の `org`

#### 連携先が読む、本人の入れる Org の一覧（ADR 0143）

**ゴール**：業務サービスの画面に、本人が切り替えられる Org を名前で並べられる。

- [x] `POST /oauth2/orgs`。自前の API に向けたトークンでも、2 つの Org の ID と名前が返るテストがある
- [x] 許していない連携先、ほかの連携先のトークン、交換したトークンには返らないテストがある
- [x] 終了・停止した所属と、停止中の Org が含まれないテストがある

#### 連携先ごとに使える人の絞り込み（ADR 0149）

**ゴール**：会社が契約した他社のツールを、その会社の人だけに開いてつなげる。

- [x] 絞り込みを置いていない連携先は、今までどおり全員が使えるテストがある
- [x] OIDC・SAML・WS-Federation・Device Authorization Grant・CIBA・Token Exchange で、当たらない人が断られるテストがある
- [x] 絞った後に、発行済みのトークンと認可コードが使えなくなるテストがある
- [x] 相手の Org・Group・人を消しても、全員には開かないテストがある
- 連携先へアカウントを送り出す SCIM のクライアント、SAML・WS-Federation の運営者の画面、本人が使えるツールの一覧（後続）

#### 他の認証基盤の利用者の取り込み（ADR 0154）

**ゴール**：Keycloak や Auth0 から、利用者にパスワードを設定し直させずに乗り換えられる。

- [x] フィーチャー `user_import`（既定オフ）。管理 API と `iam users import`。オフなら 404 で、取り込んだ人は止めた後もログインできるテストがある
- [x] ほかの実装で作った bcrypt・argon2・PBKDF2・scrypt のハッシュでログインでき、argon2id に作り直すテストがある
- [x] 既にいるユーザー、確認の済んでいないアドレス、止められている人に触れないテストと、範囲の外のハッシュを拒むテストがある
- 初回のログインで前の基盤に問い合わせる段階的な移行、2 要素目の取り込み

---

## v1.0 の条件

- [ ] OIDC の適合試験と WebAuthn の適合試験に合格（既知の差異を明記。手元と CI の分は [OIDC](oidc-conformance.md)・[WebAuthn](webauthn-conformance.md)。残りは、公開した環境での実行と、FIDO Alliance の道具での実行）。M8 以降の範囲は、v1.0 の時点で完成しているフィーチャーに限る（ADR 0089）
- [x] 脅威モデルと不変条件のテストが揃っている（13.5。[threat-model.md](threat-model.md)）
- [ ] 第三者のセキュリティ監査を完了し、指摘に対応した
- [ ] 公開 API・Webhook・トークンのクレーム・Go ライブラリのポートの v1 を凍結した（11.10）
- [x] 運用文書が揃っている（[operations.md](operations.md)）
