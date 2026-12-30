# 0167. 機密の連携先は、登録のときに PKCE の必須を外せる

- 状態: 承認
- 日付: 2026-12-30
- 関連: [design.md](../design.md) 5.5、[0066](0066-oidc-authorization-code-flow.md)、[0117](0117-fapi2-security-profile.md)、[OIDC の適合性メモ](../oidc-conformance.md)

## 背景

認可コードフローでは、どの連携先にも PKCE（S256）を求めている（0066）。PKCE を送れない既製の RP は繋がらない。OpenID Foundation の
適合試験（Basic OP）も PKCE を送らないので、1 つも通らず、ほかの不適合を見つけることもできなかった。

RFC 9700（OAuth 2.0 Security BCP）2.1.1 は、公開クライアントには PKCE を必須とし、機密のクライアントには勧めるにとどめる
（OpenID Connect の `nonce` を代わりに使ってよい）。

## 決定

- 連携先に `pkce_optional`（既定 false）を足す。true なら、PKCE をまったく送らない認可要求も受ける
- 既定は今までどおり必須。外すのは運営者が連携先ごとに選んだときだけで、監査ログに残る
- **送ってきた PKCE は必ず確かめる**。`code_challenge` か `code_challenge_method` のどちらかでもあれば S256 を求める
- **ダウングレードを防ぐ**（RFC 9700 2.1.1）。`code_challenge` の無いコードに `code_verifier` を付けた交換は `invalid_grant`。途中で
  `code_challenge` を抜かれたことが分かる
- 公開クライアント（`none`）と FAPI 2.0 の連携先では登録できない（`invalid_client_metadata`）。realm の設定で後から FAPI 2.0 になった
  連携先と、コードを出した後に外す設定を取り消した連携先でも、PKCE の無い要求は通らない

## 結果

- PKCE を送れない RP（Basic OP の適合試験を含む）を繋げる
- 外した連携先では、認可コードを盗まれて差し込まれる攻撃を、RP が `nonce` を確かめることに頼る。運営者の画面と管理 API の説明に、
  PKCE を送れない RP だけに使うと書く

## 検討した代替案

- **機密の連携先では、いつも任意にする**：設定が要らない。だが、今 PKCE で守られている連携先が、送り忘れても気づかなくなる
- **`nonce` があれば PKCE を省ける**：RFC 9700 の書き方に近い。だが、RP が `nonce` を確かめているかは iam から見えない。運営者が
  確かめて選ぶほうがはっきりする
- **適合試験のためだけのビルドや設定にする**：製品と違うものを試験することになる
