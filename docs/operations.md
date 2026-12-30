# 運用

本番で運用するホスト先のための手順（roadmap M6）。設計の根拠は [design.md](design.md) と ADR にある。

## 1. 構成

テストしている構成は2つ。どちらも E2E（`cmd/iam/e2e_test.go`）を CI で通している。

| 構成 | Storage | EphemeralStore | 用途 |
|---|---|---|---|
| 単一インスタンス | SQLite | インメモリ | 小規模・検証。インスタンスは1台だけ |
| 複数インスタンス | PostgreSQL | Redis | 本番。インスタンスを並べられる |

- 複数インスタンスでは `server.multi_instance: true` にする。インメモリの EphemeralStore は共有されないため、この設定では起動を拒否する
- 公開 API（既定 `:8080`）と管理 API（既定 `127.0.0.1:8081`）は別のリスナー。管理 API は内部のネットワークだけに出す
- リバースプロキシやロードバランサーの後ろに置くなら、`server.trusted_proxies` にプロキシの IP か CIDR を書く。書かないと全員の接続元がプロキシの IP になり、接続元ごとのレートリミットを全員で共有する。プロキシ以外の範囲は入れない（そこからは X-Forwarded-For で接続元を偽れる。ADR 0088）
- `/healthz` は Storage に届くかを返す（ロードバランサーのヘルスチェックに使う）
- DB との時刻がずれていれば起動時に警告する（`server.clock_skew_warn`、既定 1 秒）。NTP で合わせる
- 公式イメージは全部入り（`ghcr.io/imohiyoko/iam`）と最小構成（`-minimal`）。自分の構成は `iam build` で作る（README、ADR 0073）。
  署名は `cosign verify ghcr.io/imohiyoko/iam@<digest> --certificate-identity-regexp 'https://github.com/imohiyoko/iam/' --certificate-oidc-issuer https://token.actions.githubusercontent.com` で確かめる

### 最初の運営者

`iam operator create -config iam.yaml -email <address>` で作り、表示されたリンクでログインする。運営者の操作には、この iam に登録した
passkey での認証が要る（`security.operator.require_passkey`、既定でオン。ADR 0152）。リンクの画面（`/login/link`）は、ログインの
あとで passkey の登録を勧める。登録すると、その passkey でログインし直す。以降はホスト型ログイン画面（`/login`）の
「passkey でログイン」で入る。リンクのセッションのままでは管理 API は `401 passkey_required` になる。

運営者は、passkey かリンク（運営者が渡したログイン用リンク・復旧用リンク）のセッションでなければ passkey を足せない
（`401 passkey_required`）。上流の IdP やメールのコードのセッションで足した passkey で、管理 API に届く道を塞ぐため。
passkey を失ったら、ほかの運営者が `/v1/admin/users/{id}:login_link` でリンクを渡すか、`iam operator create` を使い直す。

### 通知の配信とサービスアカウント

メールの届け方は `notifier.driver` で選ぶ。

**iam から直接送る（`smtp`。ADR 0156）**：送信サーバー（Postfix、SES などの submission）を設定する。配信用のアプリもサービスアカウントも
要らない。設定の例は [iam.example.yaml](../iam.example.yaml)。

- 差出人のドメインの SPF・DKIM・DMARC は、送信サーバーの側で整える。バウンスも送信サーバーが受ける
- 招待・ロックの解除・端末の締め出しの解除のメールは、iam に画面が無いので `link_org_invitation`・`link_lock_release`・
  `link_device_block_release` の設定が要る。無ければ起動時に警告し、送らない
- 文面を変えるには、`template_dir` に `<種類>.<言語>.txt`（1 行目が `Subject: 件名`、2 行目が空行、後が本文）を置く。
  組み込みの文面は `adapters/notifier/smtp/templates/` にある。同じ名前の `.html` を足すと HTML も付く
- 届いたかは監査ログの `notification.sent`（送信サーバーが受け取った）と `notification.undeliverable` で確かめる

**外部の配信の仕組みに任せる（`webhook`）**：外部の配信側（メールの送信など）は、配信用のサービスアカウントの API キーで `POST /v1/admin/notifications/{id}:claim` を呼ぶ（design.md 2.4）。
`iam service-account create -config iam.yaml -name delivery` で作り、表示された API キーを配信側の秘密の管理に置く（表示は1回だけ）。
汎用のサービスアカウント（フィーチャー `service_accounts`）は管理 API で作り、client credentials で短命のトークンを使う（ADR 0074）。

## 2. 鍵のバックアップ

KeyStore（`file`・`env`、または KMS で包む `awskms`・`gcpkms`・`vault`）には次の鍵がある。**鍵を失うと、メールアドレスなどの個人情報と監査ログの全文は復元できない**（9.5）。

| 鍵 | 用途 | 失ったとき |
|---|---|---|
| マスター鍵（`master_keys`） | ユーザーごとのデータ鍵を包む | 暗号化した個人情報（メール、TOTP、IP など）を読めない |
| インデックス鍵（`index_keys`） | メールのブラインドインデックス | メールでユーザーを引けない（ログインできない） |
| 監査の鍵（`audit_keys`。省ける） | 監査ログのハッシュチェーンの HMAC（ADR 0086） | その鍵で作った監査ログの改ざんを確かめられない（`storage import` の検証が通らない） |

OIDC の署名鍵と、監査ログの日ごとの鍵は Storage にあり、マスター鍵で包まれている。

手順：

1. `iam keys generate -out keys.json` で作った直後に、keys.json を Storage とは別の場所（秘密の管理サービス、オフラインの媒体など）に複製する。ファイルの権限は 0600
2. `env` の KeyStore では、同じ JSON を秘密の管理サービスに置き、環境変数 `IAM_KEYS` で渡す（読み込んだ後に環境変数から消す）
3. DB のバックアップと鍵のバックアップは別々に保管する（片方だけが漏れても読めないように）。DB だけを戻すときは、そのバックアップを取った時点の鍵が要る
4. マスター鍵を入れ替えるときは、新しい鍵を `master_keys` に足して `current_master_key` を変える。古い鍵は消さない（既存のデータ鍵の復号に要る）。インデックス鍵の入れ替え（全件の再計算）はまだ無い
5. 監査の鍵は `iam keys generate` で作る鍵の組に入る。前からある keys.json には、32 バイトの乱数（base64）を `audit_keys` に足して `current_audit_key` にその ID（`ak_…`）を書けば、その後の監査ログから鍵付きになる。入れ替えも同じ手順で、古い鍵は監査ログの保持期間（`realm.audit_retention`）が過ぎるまで消さない。一度鍵付きにしたら `current_audit_key` を外さない（鍵なしに戻ったレコードは改ざんとみなされる）。鍵を足す前からの監査ログがあれば、鍵を足す前の最後の seq を `audit_unkeyed_until` に書く（書くまで `storage import` の検証は鍵なしのレコードで止まる。新しく `iam keys generate` で作った構成では要らない）

KMS で包んでいるときは、4 と 5 の編集を `iam keys unwrap` で平文に戻して行い、`iam keys wrap` で包み直す（下の節）。

### 鍵を KMS で包む

`file` と `env` では、平文の鍵が設定の置き場所（ディスク、秘密の管理）に残る。`awskms`・`gcpkms`・`vault` なら、置くのは KMS の鍵で
包んだファイルだけで、KMS で復号できる主体だけが起動できる（ADR 0155）。設定の例は iam.example.yaml にある。

| driver | KMS の鍵 | サーバーの権限 | 包む人に足す権限 |
|---|---|---|---|
| `awskms` | 対称鍵（`SYMMETRIC_DEFAULT`） | `kms:Decrypt` | `kms:Encrypt` |
| `gcpkms` | `ENCRYPT_DECRYPT` の鍵 | `roles/cloudkms.cryptoKeyDecrypter` | `roles/cloudkms.cryptoKeyEncrypter` |
| `vault` | Transit の `aes256-gcm96` など | `transit/decrypt/<key>` の `update` | `transit/encrypt/<key>` の `update` |

包む人には両方の権限が要る（包んだ後に、ほどけることまで確かめるため）。包んだファイルは、サーバーの主体から書き込めない場所に置く。
復号の権限と書き込みの両方を持つ人は、暗号化の権限が無くても、今のファイルの 1 回限りの鍵を取り出して中身を差し替えられる。

鍵を使った記録は、AWS では CloudTrail に残る。Google Cloud は Cloud KMS のデータアクセス監査ログを、Vault は audit device を有効にする
（どちらも既定では残らない）。

- 新しく始める：設定の `keystore` を書いてから `iam keys generate -config iam.yaml -out keys.wrapped.json`。平文はディスクに置かれない
- `file` から移す：設定の `keystore` を KMS に替えてから `iam keys wrap -config iam.yaml -in keys.json -out keys.wrapped.json`。鍵は変わらないので
  データの移行は無く、`file` のインスタンスと同時に動いてよい。全台が替わったら keys.json をサーバーから消す（オフラインの控えは残す）
- `env` から移す：環境変数の JSON を権限 0600 のファイルに書き、同じ手順で包む
- 鍵を足す・入れ替える、別の KMS に移す：`iam keys unwrap -config iam.yaml -out keys.json` で平文に戻し、編集し、（移すなら新しい設定で）
  `iam keys wrap` で別の名前に包み、差し替えて全台を再起動する。作業が終わったら平文を消す
- **KMS の鍵を消す・使えなくすると、包んだファイルは二度とほどけない。** `iam keys unwrap` で作った平文の控えをオフラインの媒体に置くか、
  別の KMS の鍵でも包んだものを持つ。KMS の鍵の削除の保護と待ち期間（AWS は 7〜30 日）も使う
- KMS の側の自動ローテーションでは包み直しは要らない（古い版が残る限りほどける）。Vault で `min_decryption_version` を上げるときは、
  先に鍵をローテーションして包み直す
- AWS の `key` にはエイリアスより ARN を勧める。エイリアスを別の鍵に向けると、前の鍵で包んだファイルはほどけず、次の再起動で止まる。
  鍵を替えるときは、`key` を新しい鍵の ARN にした設定で包み直し、ファイルと設定を一緒に配る。前の鍵は全台が替わるまで消さない
- KMS を呼ぶのは起動（と `iam` の CLI）のときの 1 回だけ。動いている間に KMS が止まっても影響は無いが、その間の再起動はできない。
  復号の権限を取り上げても、動いているインスタンスは再起動まで止まらない
- 守れるのは、設定のファイル・ディスク・バックアップからの漏洩。動いているプロセスのメモリを読める人からは守れない

削除したユーザーのデータ鍵は消える（crypto-shredding）が、DB のバックアップには残る。バックアップの保持期間を決め、期間を過ぎたものは消す。

## 3. アップグレード

データ形式は前進のみ。保証するのは「1つ前のバージョンのバイナリが同じデータで動く」こと（11.12）。

1. リリースノート（[CHANGELOG.md](../CHANGELOG.md) と同じ）で、壊れる変更・マイグレーションとデータ形式の変更を確かめる
2. DB をバックアップする
3. `iam migrate -config iam.yaml` を1台から実行する（`storage.auto_migrate: true` なら起動時に行う。複数インスタンスでは false にして明示的に実行する）
4. インスタンスを1台ずつ入れ替える。古いバイナリと新しいバイナリが同時に動いてもよい
5. 失敗したら1つ前のバイナリに戻す（マイグレーションは戻さない）

本体の更新とフィーチャーの構成の変更は、別のデプロイで行う。

バージョンごとの注意:

- JWT のアクセストークン（ADR 0123）を入れた版から、`oidc.retired_key_ttl` は `oidc.id_token_ttl` に加えて `oidc.access_token_ttl` より長くなければ起動を拒む（フィーチャーを使うかどうかに関わらない）。既定値（7 日・1 時間・10 分）のままなら影響はない。`access_token_ttl` を長くしている構成は、入れ替えの前に `retired_key_ttl` を両方より長くする
- Back-Channel Logout の送り先を確かめる版（ADR 0161）から、公開でないアドレスの `backchannel_logout_uri` には既定で送らず、送信にプロキシを使わない。連携先が社内のアドレスにあるか、外への通信にプロキシが要る構成は、入れ替えの前に `oidc.backchannel_logout.allow_private_networks: true` にする

`oidc.access_token_ttl`・`oidc.id_token_ttl` と `oidc.retired_key_ttl` を変えるときの順序:

- 縮めるときは、先にトークンの寿命（`access_token_ttl`・`id_token_ttl`）を縮めて全台に出し、古い寿命で発行したトークンがすべて期限を過ぎてから `retired_key_ttl` を縮める。逆の順にすると、まだ有効な JWT の鍵が JWKS から先に消え、リソースサーバー・RP が検証できなくなる
- 延ばすときは、先に `retired_key_ttl` を延ばしてから、トークンの寿命を延ばす

## 4. 構成の変更（フィーチャー）

```sh
iam features plan -config iam.yaml -build build.yaml   # 次のバイナリで起動できるか
```

- 追加：新しいバイナリを全台に配る → 設定の `features` に足す → `iam features enable <name>`（準備処理の後に active）→ 全台を再起動する
- 削除：`iam features disable <name>`（disabling になる）→ 全台を再起動する（書き込みが止まる）→ データを片付ける
  （`-purge`、または共有 Org は管理 API で削除。`realm.org_deletion_grace`（既定 30 日）が正なら、削除は猶予期間の後にスケジューラが実行するまで終わらない。すぐ消すなら `{"immediate": true}` を付ける）→ もう一度 `iam features disable <name>` で台帳から消える → 設定から外し、含まないバイナリを配る
- 依存するフィーチャー（`quota` と `org_login_policy` は `org` に依存）を先に無効にする
- 台帳にあるフィーチャーを含まないバイナリは起動を拒否する

## 5. Storage の移行

SQLite から PostgreSQL へ（逆も）：

1. 書き込みを止める（インスタンスを止める）
2. `iam storage export -config from.yaml -out dump.jsonl`
3. 移行先の KeyStore に、移行元と同じ鍵（`master_keys` と `index_keys`、監査の鍵を使っていれば `audit_keys` と `current_audit_key`、`audit_unkeyed_until`）を置く。新しい鍵を作らない（書き出しは鍵を含まず、`storage import` はマスター鍵・インデックス鍵が合うかを確かめないので、違う鍵では個人情報を復号できず、メールの検索もできない）
4. 移行先で `iam migrate -config to.yaml`、続けて `iam storage import -config to.yaml -in dump.jsonl`（空の Storage にだけ入る。監査ログのチェーンを検証する）
5. 設定を移行先に変えて起動する

dump.jsonl には暗号化した個人情報が入る。移行が終わったら消す。

## 6. 保持期間

- 監査ログは `realm.audit_retention`（既定 90 日）を過ぎたら先頭から消す。長期保管は SIEM で行う。消した位置は `audit.truncated` として SIEM に届く
- 失効したセッション、配送済みの outbox、発火済みの予約イベント、期限の切れたサービスアカウントのトークンは `realm.ended_retention`（既定 7 日）の後に消す
- メールのアドレスを持たない構成は `realm.email_storage: index_only`（9.6、ADR 0072）

## 7. 障害時の手順

| 症状 | 原因 | 対応 |
|---|---|---|
| `/healthz` が 503、API が 503 | Storage に届かない | DB を復旧する。認証は失敗側に倒れる（セッションの Cookie は消さない） |
| ログインのフローやレート制限の確かめが失敗する | Redis に届かない | Redis を復旧する。フローの途中の状態は失われ、利用者はやり直す |
| SIEM にイベントが届かない | EventSink の送り先の障害 | 送り先を復旧する。outbox に溜まり、復旧後に送られる（少なくとも1回。イベント ID で重複を除く） |
| 通知が届かない | Notifier の送り先の障害 | 同上（outbox から再送する）。`smtp` では、アプリケーションログの `notifier smtp:` の行（接続・TLS・認証の失敗と応答の番号）と、監査ログの `notification.undeliverable` の `reason` を見る。復旧すると 1 分以内に送り直す。期限の過ぎたコードとリンクは送らない |
| 起動を拒否する（ledger does not match binary） | 台帳とバイナリの構成が合わない | 前のバイナリに戻すか、`iam features plan` で手順を確かめる |
| 起動を拒否する（the key store does not hold the master key this storage was written with） | KeyStore の鍵が、DB を書いたときのものと違う（別の環境の鍵、バックアップの取り違え） | その DB を使っていた KeyStore に戻す。新しい鍵を作って起動しない |
| 起動を拒否する（鍵） | KeyStore を読めない | 鍵のファイルの権限（0600）と環境変数を確かめ、バックアップから戻す。KMS で包んでいれば、KMS に届くか、復号の権限があるか、設定の `key` が包んだ鍵と同じかを確かめる（2章） |
| `storage import` が監査ログの検証で失敗する | 監査ログの改ざん、書き出しの破損、または移行先の KeyStore に監査の鍵（`audit_keys`）・`audit_unkeyed_until` が無い | 監査の鍵が無いなら、移行元と同じ `audit_keys`・`current_audit_key`・`audit_unkeyed_until` を移行先に置き、移行先の Storage を空に戻して `storage import` をやり直す（取り込みは空の Storage にしかできない）。破損なら書き出しをやり直す。改ざんならインシデントとして扱い、SIEM の記録と照らし合わせる |
| 運営者のアカウントの乗っ取りが疑われる | ― | 別の owner が管理 API で停止（`security_risk`）し、全認証情報と全セッションを無効化する（`POST /v1/admin/users/{id}/credentials:revoke-all`）。運営者がいなければ `iam operator create` で作り直す |
| 署名鍵の漏洩が疑われる | ― | 運営者のトークンで `POST /v1/admin/signing-keys:rotate`（`Authorization: Bearer …`、`Content-Type: application/json`、本文 `{"alg": "ES256"}` か `{"alg": "ML-DSA-65"}`、フィーチャー `rs256` を使っていれば `{"alg": "RS256"}`）を実行し、漏れた鍵のアルゴリズムを新しい鍵に切り替える。古い鍵は `oidc.retired_key_ttl`（既定 7 日）の間 JWKS に残り、その間は漏れた鍵で署名した ID トークンと JWT のアクセストークンが RP・リソースサーバーの検証を通りうる。個別に失効させる API は無いので、`oidc.retired_key_ttl` を `oidc.id_token_ttl` と `oidc.access_token_ttl`（JWT のアクセストークン。ADR 0123）を少し超える値に一時的に下げて全台を再起動し、残る期間を縮める。この短縮は漏れた鍵だけでなく、ほかの退役した鍵も JWKS から早く消すため、トークンの寿命を最近縮めていて 3 章の待ち時間が過ぎていなければ、古い寿命で発行されたまだ有効なトークンも検証できなくなり、利用者に再認証が要ることがある。影響の範囲を記録し、RP と、JWT のアクセストークンを JWKS で確かめるリソースサーバーに、古い `kid` を信頼しないよう伝える |
| マスター鍵の漏洩が疑われる | ― | DB の漏洩と合わせて評価する。新しいマスター鍵に切り替え（2章）、データ鍵の包み直しは今は無いため、影響を記録する |

## 8. 利用者の CLI（iam-cli）

ADR 0151。サーバー側に専用のフィーチャーは無い。使うログインの方法に合わせて準備する。

1. 端末でメールアドレスとパスワードを使うなら、フィーチャー `password` を有効にする（TOTP は標準、HOTP・SMS はそれぞれのフィーチャー）
2. サービスの API 向けのトークン（`iam-cli token`）と `login -browser` には、CLI 用の公開クライアントを 1 つ登録し、`client_id` を配る

   ```sh
   curl -H "Authorization: Bearer $OPERATOR" -H 'Content-Type: application/json' https://<管理 API>/v1/admin/clients \
     -d '{"name":"iam-cli","token_endpoint_auth_method":"none","redirect_uris":["http://127.0.0.1/callback"]}'
   ```

3. 利用者は、受け取った `client_id` を必ず `iam-cli profile set -client-id …` で登録する（無いと `token` と `login -browser` は使えない）。
   API ごとに向き先を分けるなら、フィーチャー `resource_indicators` でリソースを登録し、`clients` にこの `client_id` を入れる。利用者は
   `-resource … -scope …` も指定する
4. 使える人を絞るなら、この連携先に絞り込み（ADR 0149）を置く。会社のネットワークからのログインだけに限るなら、Org のログインポリシーの `ip_allowlist` を置き、
   利用者は `profile set -org <Org の ID>` を指定する（合わなければ CLI のログインは失敗する）。
   この制限はログインと Org の切り替えのときだけ効き、受け取ったトークンは期限まで外からも使える。API の利用も社内に限るなら、API の側でも接続元を制限する

端末を失くしたときは、本人の画面のセッションの一覧か、運営者の無効化で失効させる。CLI の `logout` もサーバーの側を失効させる。

## 9. 監視（メトリクス）

ADR 0157。`server.metrics_addr` を書くと、その待ち受けの `GET /metrics` に Prometheus の形式で出す（書かなければ集めない）。

```yaml
server:
  metrics_addr: "10.0.0.5:9090" # 内部のアドレス。公開 API・管理 API とは別のポート
```

**認証は無い**。ログインの成否の件数や負荷が分かるので、Prometheus からだけ届くようにする（公開のロードバランサーに載せない）。
複数インスタンスでは、ロードバランサー越しではなくインスタンスごとに集める。アラートの例は [prometheus-alerts.yaml](prometheus-alerts.yaml)。

| 見つけたい障害 | 見るもの | 対応 |
|---|---|---|
| DB に届かない・書けない | `iam_storage_transactions_total{outcome="error"}` が増える。応答が無いときは `iam_storage_transactions_in_flight` が溜まる | 7 章の「Storage に届かない」 |
| DB が詰まっている | `iam_storage_transaction_wait_seconds`（順番待ち）と `iam_storage_transaction_duration_seconds`（実行）。ラベル `kind` は `write`（書き込みを含む）と `read`（読むだけ）。`write` は全インスタンスで 1 つずつ進むので、1 つが遅いと全体の順番待ちが伸びる。`read` は順番を待たないので、`read` の待ちが伸びたら接続（`max_open_conns`）が足りない（ADR 0166）。接続のプールは `go_sql_*{db_name="storage"}` | DB の負荷とロックを調べる |
| Redis に届かない | `iam_ephemeral_operations_total{outcome="error"}` が増える | 7 章の「Redis に届かない」 |
| 5xx や遅い応答 | `iam_http_requests_total` と `iam_http_request_duration_seconds`（`listener`・`route` ごと） | 同じ時刻のアプリケーションログを見る |
| 監査ログ・通知が外に出ない | `iam_outbox_oldest_pending_age_seconds{topic="audit"}`・`{topic="notification"}` が伸びる | 7 章の「SIEM にイベントが届かない」「通知が届かない」 |
| 連携先へのログアウトの知らせが届かない | `iam_outbox_messages_total{topic="backchannel_logout",outcome="undelivered"}` が増える（失敗すると積み直すので、経過時間は伸びない） | 連携先の Back-Channel Logout の URL を確かめる。ログの理由が `destination is not a public address` なら社内のアドレスなので、送ってよければ `oidc.backchannel_logout.allow_private_networks: true` にする（ADR 0161）。外への通信にプロキシが要る環境でも同じ設定が要る |
| 定期の処理が止まった | `iam_job_last_success_timestamp_seconds` が `iam_job_interval_seconds` の何倍も古い | `iam_job_runs_total{outcome="failure"}` とログで理由を見る |
| ログインできない・総当たり | `iam_events_total` の `login.failed` と `login.succeeded` の割合、`rate_limit.triggered` | 外部の IdP の障害か、攻撃かを監査ログで見分ける |

- `outcome="rolled_back"` は、処理が断った（権限が無い、見つからないなど）トランザクションで、障害ではない。`canceled` は呼び出し元が切ったもの
- ログインと復旧の要求の時間には、応答時間の下限（`security.login.min_response_time`、既定 300 ミリ秒）が含まれる
- 定期の処理の最後の成功は、最初に成功するまでプロセスの開始時刻になる
- Webhook の購読・SSF・LDAP の相手側の失敗は、相手ごとの状態（管理 API）と監査ログに残る。定期の処理の失敗には数えない

## 10. 他の認証基盤からの乗り換え

Keycloak や Auth0 の利用者を、パスワードのハッシュごと移す（フィーチャー `user_import`。ADR 0154）。利用者は前のパスワードのまま
ログインでき、初めてのログインで iam の形式（argon2id）に作り直される。

1. `features` に `password` と `user_import` を足し、`realm.verified_via` に `admin` があることを確かめて起動し直す（動いている台帳には `iam features enable`。4 章）
2. 前の基盤から書き出す
   - Keycloak：`kc.sh export --dir export --realm <realm> --users different_files`（`realm-users-*.json` ができる）。管理画面の書き出しにはハッシュが入らない
   - Auth0：サポートにパスワードのハッシュの書き出しを頼む（JSON Lines）。**止められている（blocked）人の印が入っていない**ので、
     そのまま流すとその人たちもログインできる。Management API で `blocked:true` の人の `user_id` を集めて 1 行に 1 つずつ
     `blocked.txt` に書き、印を足す：
     `jq -c --rawfile b blocked.txt '($b | split("\n")) as $x | .blocked = (("auth0|" + ._id["$oid"]) as $i | $x | index($i) != null)' export.json > users.json`
   - ほか：下の形に直す
3. 書き込まずに確かめる：`iam users import -config iam.yaml -format keycloak -dry-run export/<realm>-users-*.json`
4. 取り込む：`-dry-run` を外し、`-out map.jsonl` を付ける。`map.jsonl` に前の ID（`external_id`）と iam の ID（`user_id`）の対応が入る。
   連携先のアプリが前の ID で人を覚えていれば、これで付け替える
5. 終わったら、書き出したファイルを消し、`iam features disable -config iam.yaml user_import` で止める（取り込んだ人はそのままログインできる）

途中で止まったら、同じファイルをもう一度流す。取り込み済みの人は `email_exists` になるだけで変わらず、`user_id` は結果に出るので、対応は
揃う。`-out` には新しい名前を付ける。フラグはファイルより前に書く。

`-format jsonl`（既定）は 1 行に 1 人：

```json
{"external_id": "42", "email": "a@example.com", "email_verified": true, "password_hash": "$2b$12$…"}
```

| 前のハッシュ | `password_hash` |
|---|---|
| bcrypt（コスト 14 まで） | そのまま（`$2a$`・`$2b$`・`$2y$`） |
| argon2id・argon2i | そのまま（PHC 文字列） |
| PBKDF2 | `$pbkdf2-sha256$i=<回数>$<ソルトの base64>$<ハッシュの base64>`（`sha1`・`sha512` も同じ形） |
| scrypt | `$scrypt$ln=<log2 N>,r=<r>,p=<p>$<ソルトの base64>$<ハッシュの base64>` |

Django の `pbkdf2_sha256$<回数>$<ソルト>$<ハッシュ>` は、ソルトの文字列を base64 にしてこの形に直す。

| 結果の `error` | 意味 |
|---|---|
| `email_not_verified`・`user_disabled` | 前の基盤でメールの確認が済んでいない・止められている。取り込まない |
| `password_hash_unsupported` | 知らない形式か、パラメータが範囲の外。`password_hash` を外せば、パスワードなしで登録できる（本人はメールのコードで入る） |
| `email_exists` | もういる。触れない（`user_id` は既にいる人のもの） |
| `invalid_email`・`invalid_external_id` | 形の誤り（ユーザー名だけでメールの無い人も含む） |
| `unavailable` | 一時的な失敗。もう一度流す |

気を付けること：

- 2 要素目（TOTP・passkey）は移らない。持っていた人は `-out` の `notes` に `second_factor_not_imported` と出るので、登録し直してもらう
- ソーシャルログインなど外部の IdP との結び付きも移らない
- bcrypt のコスト 13 以上のように照合が 300ms を超えるハッシュを移すときは、移行の間 `security.login.min_response_time` を照合の時間より長くする
  （短いと、応答時間からアカウントの有無を読まれうる）
- まだログインしていない人がいる間は、`user_import` の無い前のバージョンに戻さない（その人のパスワードのログインが失敗する）

## 11. 本番に出す前の確認

第三者の監査が済むまで、iam は実験段階で、本番での利用は推奨していない（[SECURITY.md](../SECURITY.md)）。それでも使うと決めたときの確認。

| 確かめること | 見る場所 |
|---|---|
| `dev: false`。`notifier.driver` は `smtp` か `webhook` | 1 章 |
| 複数のインスタンスで動かすなら PostgreSQL と Redis で、`server.multi_instance: true` | 1 章、14 章 |
| 管理 API・メトリクス・PostgreSQL・Redis に、外のネットワークから届かない | 1 章、9 章 |
| `server.trusted_proxies` に、前段のプロキシだけを書いた | 1 章 |
| 公開 API は前段で TLS を終える。TLS 1.2 以上。前段から iam までの間も、信じられるネットワークか TLS | 下の「TLS」 |
| DB と Redis への接続に TLS と認証を使う（PostgreSQL は `sslmode=verify-full`、Redis は `rediss://` とパスワード） | 14 章 |
| 鍵の複製が DB のバックアップと別の場所にあり、KMS で包んだか、ファイルの権限が 0600 | 2 章 |
| バックアップから戻せることを試した | 12 章 |
| 運営者が 2 人以上いて、それぞれ passkey を 2 つ以上登録した（1 つの端末を失くしても入れる） | 1 章 |
| 監査ログを SIEM など外に送っている | 6 章、7 章 |
| アラートを設定し、鳴ることを確かめた | 9 章 |
| すべてのインスタンスと DB の時計が合っている | 1 章 |
| ログインの守り（`account_lockout`・`bot_protection` など、既定でオフのもの）を使うか決めた | design.md 11.17 |
| 使う設定で守れないものを読み、受け入れた | [threat-model.md](threat-model.md) 4 章 |

### TLS

公開 API は、前段のプロキシやロードバランサーで TLS を終える。TLS 1.2 以上にし、TLS 1.2 の暗号スイートは次に絞る（FAPI 2.0 はこれを求める）。

- `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`・`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`
- `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`・`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`

TLS 1.3 のスイートはそのまま使える。iam が自分で TLS を終える待ち受け（`server.client_certificates.mtls_addr`）は TLS 1.2 以上で、スイートは Go の既定になる。

## 12. バックアップと復元の訓練

取るものは 3 つ：DB、KeyStore の鍵、設定（`iam.yaml`・`build.yaml`・環境変数の控え）。Redis は取らない（途中のログインとキャッシュだけ）。

### 取る

- PostgreSQL：マネージドの自動バックアップと時点復旧を使う。自分で取るなら `pg_dump -Fc -f iam.dump <データベース>`
- SQLite：動いたまま写すなら `sqlite3 iam.db "VACUUM INTO 'backup.db'"`。ファイルだけをコピーすると、WAL にある分が抜ける
- 鍵は 2 章。DB と同じ場所に置かない

### 戻せるかを試す

本番と分けた環境で、少なくとも半年に 1 回と、鍵や DB の構成を変えたときに行う。**本番の通知先・Webhook・SIEM に届かない、外に出られない環境で行う**。
戻した DB には送る前のメールやログアウトの知らせが残っていて、起動すると送り始める。

1. 空の DB に戻す（PostgreSQL は `pg_restore --no-owner -d <データベース> iam.dump`、SQLite はファイルを置く）
2. バックアップを取ったときの鍵を置く
3. 監査ログのチェーンを確かめる。書き出して、空の SQLite に読み込むと、読み込みがチェーンを検証する

   ```sh
   iam storage export -config restored.yaml -out dump.jsonl
   iam storage import -config empty.yaml -in dump.jsonl   # audit chain verified と出る。empty.yaml は、同じ鍵と空の SQLite を指す
   ```

4. 戻した DB で起動し（`dev: true` と `notifier.driver: dev` なら、コードがログに出る）、いつものアカウントのメールアドレスでログインできることを確かめる。**新しいアカウントができたら、インデックス鍵が違う**
5. かかった時間と、失われたデータの幅（最後のバックアップからの時間）を記録する。終わったら、環境と dump.jsonl を消す

### 本番を戻した後

バックアップより後の変更は無かったことになる。次のものは **安全でない側に戻る** ので、SIEM に送ってあった監査ログの、バックアップより後の分を見てやり直す。

| 戻ってしまうもの | 見るイベント | やり直し |
|---|---|---|
| 止めた人・サービスアカウント・Org が動く | `user.suspended`・`service_account.suspended`・`org.suspended` と `*.suspension_started` | 止め直す |
| 無効にした認証情報・トークンが使える | `credential.revoked`・`credentials.revoked_all`・`passkey.revoked`・`totp.revoked`・`personal_access_token.revoked`・`service_account.credential_revoked` | 無効にし直す |
| ログアウトしたセッションが使える | `session.revoked`・`session.ended` | 心配な人のセッションを失効させる（`POST /v1/admin/users/{id}/sessions:revoke-all`） |
| 外した権限が残る | `role.revoked` | 外し直す |
| 消した人・Org が戻る | `user.deleted`・`org.deleted` | 消し直す（本人の求めで消したものは必ず） |

監査ログの番号も戻るので、SIEM には同じ番号で中身の違うイベントが並ぶ。戻した日時を記録しておく（後で改ざんと取り違えないため）。

## 13. 事故のときの手順

どの事故でも、最初に時刻と気付いたきっかけを書き留め、監査ログとアプリケーションログを消えない場所に写す。止めるのを先に、原因を調べるのは後にする。

| 起きたこと | 止める | 調べる | 直す |
|---|---|---|---|
| 利用者のアカウントの乗っ取り | 停止（`security_risk`）し、`POST /v1/admin/users/{id}/credentials:revoke-all` | その人の `login.succeeded`・`credential.*`・`email.added`・`oidc.authorized`（接続元と端末） | 本人を確かめ、復旧用のリンク（`POST /v1/admin/users/{id}:recovery_link`）を渡す |
| 運営者のアカウントの乗っ取り | 別の owner が同じことをする。いなければ `iam operator create` | その人の操作のすべて。とくに `role.granted`・`client.*`・`connection.*`・`service_account.*` | 作られた付与・連携先・接続・サービスアカウントを消す |
| 連携先の秘密の漏洩 | その連携先の秘密を作り直す（`POST /v1/admin/clients/{id}:rotate-secret`）。急ぐなら連携先を消す | その連携先への `oidc.authorized` とトークンの発行 | `private_key_jwt` か mTLS に移す |
| サービスアカウントの鍵の漏洩 | 鍵を無効にする | そのサービスアカウントの操作のすべて | 鍵を短い期限にするか、Workload Identity に移す |
| 署名鍵の漏洩 | 7 章の表の手順で鍵を切り替える | 鍵を読めた人と経路 | 連携先に知らせ、JWKS を読み直してもらう |
| マスター鍵の漏洩 | 新しいマスター鍵に切り替える（2 章）。署名鍵も切り替える | DB かバックアップも漏れたか。両方なら、個人情報は読まれたものとして扱う | データ鍵の包み直しは無いので、今までのデータは漏れた鍵で守られたまま。DB とバックアップに届く人を絞る |
| DB だけの漏洩 | 漏れた経路をふさぐ。DB のパスワードを替える | どの時点の写しか | 鍵が漏れていなければ、個人情報・セッション・トークンはそのままでは使えない。パスワードのハッシュはデータ鍵で暗号化されている |
| 監査ログのチェーンが合わない | DB に書ける人を絞り、今の DB を写しておく | 12 章の手順で合わない位置を探し、SIEM の写しと比べる | DB に書けた人の操作を、DB のログで追う |
| iam の脆弱性 | Advisory の回避策を入れる | 影響する期間の監査ログ | 直った版に上げる（3 章） |

個人情報が漏れたおそれがあれば、当局への報告と本人への通知の期限が決まっている国がある（日本の個人情報保護法、EU の GDPR など）。期限は気付いた時から数えるので、
止めたらすぐに法務の担当者に知らせる。

iam の脆弱性を見つけたら、公開の Issue に書かずに [SECURITY.md](../SECURITY.md) の手順で知らせる。

## 14. Redis の冗長化

Redis には、途中のログイン、レート制限の数、1 回限りの印、短いキャッシュだけがある。失ってもデータは壊れないが、止まるとログインできない。

- iam は 1 つの接続先（`ephemeral.url`）に繋ぐ。Sentinel と Cluster の自動発見には対応していない。**切り替わっても名前の変わらない接続先**を渡す
  - マネージド：Amazon ElastiCache（クラスターモード無効）のプライマリエンドポイント、Google Cloud Memorystore の Standard ティアなど
  - 自分で持つ：Sentinel で切り替え、HAProxy などで常に今のプライマリへ流す
- 読み取り用のレプリカには繋がない。書けないので、ログインが失敗する
- Redis 6.2 以降
- `maxmemory-policy` は `noeviction`。ほかの設定では、メモリが足りないときにレート制限の数や 1 回限りの印が消える。メモリの使用量にアラートを置く
- ほかのアプリと同じ Redis を使わない。使うなら `ephemeral.prefix` を分け、ACL でほかのキーに触れないようにする
- 永続化（RDB・AOF）は要らない

切り替わりのときに起きること：

- 切り替わるまでの間（数秒から数十秒）、ログインは失敗する。ログイン済みの人は、セッションを DB で確かめるので使い続けられる。iam の再起動は要らない
- 途中のログインはやり直しになる
- レプリカへの複製は遅れるので、直前の書き込みが消えることがある。レート制限の数が少し戻り、使用済みの印（クライアントの署名の `jti` など）が消えて、
  その期限の間だけ使い回しに気付けないことがある

本番に出す前に、負荷をかけたまま手で切り替え、ログインが元に戻るまでの時間を確かめる。
