# 0150. ほかのサービスから受けた兆候を本人に尋ね、答えを標準の risk-level-change で返す

- 状態: 承認
- 日付: 2026-12-27
- 関連: [0118](0118-shared-signals-framework.md)、[0132](0132-access-history.md)、[0133](0133-takeover-response.md)、
  [0147](0147-ssf-risk-level-change.md)

## 背景

0147 で、各サービス（MDM の管理者の振る舞いの検知など）が送る CAEP の `risk-level-change` を、リスクの種類の点数にした。
送信側は、いつもと違う使い方を「保留」にしておき、本人が「自分だ」と確かめれば、いつもの値に入れて LOW に戻せる
（imohiyoko-go の `usage/baseline` の `Confirm`・`Reject`）。本人に尋ねる場所と、答えを送信側に返す道が無かった。

決めることは、(1) どこで尋ねるか、(2) 答えをどう返すか（独自のイベントを作るか）、(3) iam と送信側の間で知らせが往復しないか、
(4) 乗っ取った人が「自分だ」で点数を下げられないか。

## 決定

- 送信側の登録に `user_confirmation`（既定は偽）を足す。`set_risk` を許すときだけ使える。真なら、点数を上げた兆候（点数 > 0 で
  `applied`）の `ssf.signal_received` に `confirmable`・`transmitter_name`・`risk_level` を足す
- 本人のアクセス履歴（0132）に種類 `risk` の行を作る（`unusual`）。リスクの種類・水準・送信側の名前・`risk_reason` を出す
- 答えは `POST /v1/me/access-history/{id}:confirm`（「自分だ」）と `:deny`（「自分ではない」）。監査ログは `ssf.risk_confirmed`・
  `ssf.risk_denied`（details に答えた行の ID・リスクの種類・受けた水準）。答えも種類 `risk` の行にする（`answer`・`answer_for`）
  - 受けてから `security.risk_confirmation.window`（既定 72 時間）の間だけ答えられる。同じ種類のもっと新しい兆候があれば
    `409 superseded`、答え済みなら `409 already_answered`
  - 「自分だ」はそのリスクの種類の点数を本人の終わっていないセッションで 0 にする。「自分ではない」は点数を変えない
    （セッションを止めるのは 0133 の報告）
- 答えは、SSF の送信側（0118）が標準の CAEP `risk-level-change` で送る。「自分だ」は `current_level` LOW、「自分ではない」は HIGH、
  `risk_reason` は `user_confirmed`・`user_denied`、`initiating_entity` は `user`、`previous_level` は受けた水準、`reason_admin` は
  リスクの種類。`events_supported` に `risk-level-change` を足す。ストリームがこのイベントを求め、本人を対象に入れたときだけ送る
- 往復しない：送るのは本人の答えだけで、受けた兆候（`ssf.signal_received`）は送り返さない。送信側も、iam から受けた答えで
  動いた結果を iam に送り返さない（MDM の側の決め）。仮に送り返しても、LOW は点数 0 で尋ねる行を作らないので止まる
- 「自分だ」の守り：直近の認証（`max_auth_age`、権限 `me:sessions` の要件。外れれば `401 reauth_required`）に加えて、今のセッションの
  ログインに使った認証手段が前から本人のものだったこと（0133 の `CredentialsPredate`）を求める。基準の時刻は、
  `security.risk_confirmation.credential_age`（既定 7 日）前、ただしアカウントを作ったのがもっと後なら作ったとき、さらに兆候を受けたのが
  もっと前ならそのとき。外れれば `403 older_credential_required`。始めたばかりの人は、新規登録で確かめたメールなど、作ったときの
  認証手段で答えられる
- 「自分ではない」は点数を下げないので、直近の認証は求めない

## 結果

- 送信側は標準のイベントだけで「保留を入れる・捨てる」を決められる。独自のイベントや口は作らない
- 乗っ取った人は、足したばかりの認証手段では点数を下げられない。古い認証手段を盗まれていれば防げない（ほかの守りと同じ限界）
- 答えはストリームを持つすべての受信側に届く。リスクの種類は `reason_admin` で分かり、保留の無い送信側は何もしない
- アクセス履歴が動いていない（フィーチャー `access_history` が止まっている）と尋ねられない。尋ねる行は既定で作らない

## 検討した代替案

- 独自の SET のイベント（「本人が確かめた」）を作る：標準の `risk-level-change` の `current_level`・`risk_reason`・
  `initiating_entity` で足りる。ほかの受信側にも同じ形で使える
- 答えを送信側の画面で受ける：送信側ごとに本人確認の画面と再認証を作ることになる。ログインの守り（直近の認証・前からの認証手段）は iam にある
- 「自分だ」に直近の認証だけを求める：乗っ取った人は足した認証手段で再認証できる。0133 と同じく前からの認証手段を求める
- 「自分だ」に固定の日数（7 日）だけを求める：始めたばかりの人が答えられない。アカウントを作ったときを下限にする
