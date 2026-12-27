# 0147. SSF の受信側で CAEP の risk-level-change を受け、登録ごとに決めたリスクの種類の点数にする

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 5.15、[0084](0084-auth-context-and-risk-in-authz.md)、[0118](0118-shared-signals-framework.md)、
  [0128](0128-session-binding.md)、[0130](0130-scoped-and-self-releasable-locks.md)

## 背景

各サービスの API の使い方の変化（いつもと違うネットワーク・アプリの種類・量・重要な API の探り）は、1 回ごとの呼び出しを見る
各サービスでしか分からない。imohiyoko-go の `usage`（数える）と `usage/baseline`（主体ごとのいつもの値と比べる）が、その結果を
LOW・MEDIUM・HIGH の 3 段で出す。これを iam のログインの側の対応（再認証・操作の制限・ロック）につなげたい。

OpenID CAEP 1.0（2025 年 9 月に Final）には、この形の知らせとして `risk-level-change` がある（3.8 節。`principal` と
`current_level` が必須、`previous_level` と `risk_reason` が任意）。iam の受信側（0118）は今このイベントを「記録だけ」にしている。
独自の口を足すより、すでにある SSF の受信側で標準のイベントを受ける方が、ほかの送信側（EDR や外の IdP）とも同じ形で使える。

決めることは、(1) 受けたイベントで何をするか、(2) 水準を点数にどう直すか、(3) どこまで自動で効かせるか。

## 決定

- 受信側の動作に `set_risk` を足す。`risk-level-change` を受け、`set_risk` を許した送信側なら、本人の終わっていないすべての
  セッションの、登録の `risk_type` の点数を更新する（0084 の `SetUserRisk` と同じ。監査ログは `session.risk_updated`）
- 送信側の登録に `risk_type`（realm のリスクの種類の名前。例：`usage.anomaly`）と `risk_scores`（`LOW`・`MEDIUM`・`HIGH` → 0〜100）を足す。
  `set_risk` を許すなら `risk_type` は必須。`risk_scores` で省いた水準は LOW 0・MEDIUM 50・HIGH 80
- `current_level` が無いか 3 段のどれでもなければ `ignored`。`risk_type` が realm の一覧に無いか止めてあれば `refused`
  （登録のときには一覧を確かめない。種類を後から足せるように）
- `ssf.signal_received` の details に `risk_type`・`risk_score`・`risk_reason`（200 文字まで）を足す
- LOW は点数を下げる（既定 0）。送信側は、本人が「自分だ」と確かめたときなどに LOW を送って戻す
- 点数を使って何をするかは iam の今の仕組みのまま決める：名前空間・Org の要件の `risk_below`（0084）で重要な操作だけ再認証を求める、
  範囲を限ったロック（0130）を外の仕組みがかける、など。`set_risk` 自体はセッションを止めない

## 結果

- 各サービスの振る舞いの検知を、標準のイベントで iam のリスクの点数に入れられる。iam は数を持たない
- 送信側を登録し、`allowed_actions` に `set_risk` を入れるまでは、今までどおり記録だけ（段階的に入れられる）
- 点数は今あるセッションにだけ入る。知らせの後に始めたログインには入らない（ログインのリスクは 0105 で別に評価する）。
  点数の期限は持たないので、送信側が LOW を送るか、セッションが終わるまで残る
- 管理 API の `SSFTransmitterInput`・`SSFTransmitter` に `risk_type`・`risk_scores` が足された

## 追記（2026-12-27）

- 受信側は、`iss` が iam 自身の issuer の `iss_sub` も対象に結び付ける（`sub` はユーザーの公開 ID。送信側の API の対象と同じ）。
  iam でログインした人を iam の発行した `sub` で指す送信側（MDM の管理者の振る舞いの検知）が、メールアドレスを持たずに送れるようにするため。
  ほかの `iss` の `iss_sub` は、今までどおり `subject_connection` が無ければ結び付けない
- 対象の解決は動作によらず共通なので、`set_risk` だけでなく、その送信側に許した `revoke_sessions`・`suspend_user` なども
  この形の対象で動く。送信側に許す動作は `allowed_actions` で絞る（MDM には `set_risk` だけを許す）

## 検討した代替案

- **独自の管理 API で点数を受ける**：今もある `POST /v1/admin/users/{id}/risk` で足りるが、送信側ごとの許可・署名・重複の除去を
  使う側が作ることになる。SSF ならそれが揃っている
- **HIGH で自動的に停止する**：振る舞いの変化は「疑わしい」であって「乗っ取られた」ではない。止めるのは `account-disabled` を
  明示して送る送信側に任せ、`set_risk` は点数だけにする
- **ユーザーに点数を持たせ、これからのログインにも効かせる**：ユーザーごとの点数の置き場所と期限が要り、0084 の「点数はセッションに持つ」と
  合わない。必要になれば別に決める
