# WebAuthn の適合性メモ

passkey の Relying Party（サーバー）としての確かめが、[Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/) に合っているかを、
自動テストでどこまで確かめたかと、既知の差異をまとめる。応答の検証は [go-webauthn](https://github.com/go-webauthn/webauthn) に任せ、iam は
方針（使うアルゴリズム、本人確認、回数、user handle、重複）を決めて、その結果を確かめる。

FIDO Alliance の公式の道具（FIDO Conformance Tools）は、使うのに登録が要るので CI では動かしていない。**ここにあるのは FIDO の認定
（FIDO Certified）ではない**。認定を取るなら、運営者が登録し、公式の道具を動かして申請する。

## 自動テストで確かめている観点

「破る」は、その手順だけが合わない応答を、正しい鍵で署名して送ること。受けるべき形の違いは「受ける」。

| 対象（Level 3 の節） | 確かめること | テスト |
| --- | --- | --- |
| 5.4・5.5 の options | RP ID、16 バイト以上のチャレンジ、アルゴリズムの順、登録済みの除外、`allowCredentials` | `TestRegistrationCeremony`、`TestAssertionCeremony` |
| 7.1・7.2（clientDataJSON） | `type`・`challenge`・`origin`（スキーム・ポート・サブドメイン・前方一致）・`crossOrigin`・`topOrigin`・`tokenBinding` を破る。知らない項目は受ける | 同上 |
| 7.1・7.2（authenticator data） | RP ID のハッシュ、UP、UV、BE と BS の組み合わせ、BE が登録のときから変わること、拡張の印と余ったデータを破る | 同上 |
| 7.1（アルゴリズム） | ES256 と EdDSA を受け、options に無い ES384・RS256、曲線の外の鍵、`alg` の無い鍵を断る | `TestRegistrationCeremony` |
| 7.1（attestation） | `none` に中身がある、知らない形式、署名の無い・合わない `packed` を断る | `TestRegistrationCeremony`、`TestAttestationRegister`（証明書の連なりと FIDO MDS。ADR 0096） |
| 7.1（credential ID） | 1023 バイトまで受け、超えれば断る。登録済みの credential は、本人でもほかの人でも登録しない | `TestRegistrationCeremony` |
| 7.2（credential と user handle） | 知らない credential、別の passkey の ID、合わない・無い user handle を断る | `TestAssertionCeremony`、`TestLoginRejects`、`TestVerifySecondFactor` |
| 7.2（署名） | 別の鍵、変えた署名、署名の後に変えた clientDataJSON と authenticator data を断る | `TestAssertionCeremony` |
| 7.2（署名の回数） | 減った・同じ回数を断る。いつも 0 の認証器は受ける | `TestAssertionCeremony`、`TestLoginRejects` |
| 13.4.3（チャレンジ） | 1 回限り、期限（5 分）、別の人のフローで使えない | `TestChallengeIsOneShot` |
| 本物のブラウザ | ホスト型のログイン画面で登録し、入り直す。複製した認証器・本人確認の無い認証器・知らない passkey で入れない | [conformance/webauthn.mjs](../conformance/webauthn.mjs)（Chromium の仮想の認証器） |
| 壊れた入力 | 落ちずに断る | `FuzzInput`・`FuzzState`・`FuzzDecode` |

テストは `authn/method/passkey` にある。ブラウザの試験は次で動く。CI では `.github/workflows/conformance.yml` の `webauthn`。

```sh
cd conformance
npm ci && npx playwright install chromium
node webauthn.mjs
```

## 既知の差異

- **RS256 を受けない。** 受けるのは ES256 と EdDSA だけ（design.md 9.4）。公式の道具は RS256 などを使う項目を持つので、そこは不合格になる。
  RS256 しか作れない古い認証器（TPM を使う古い Windows Hello など）は登録できない
- **ログインには本人確認（UV）が要る。** passkey だけで多要素にするため。登録のときは求めるだけで（`preferred`）、無くても登録できる。
  その認証器では、本人確認ができるようになるまで passkey でのログインはできない
- **署名の回数が増えていなければ断る。** 仕様は扱いを Relying Party に任せている
- **ログインの後に backup eligible（BE）が変われば断る。**
- **別の origin の iframe の中では使えない**（`crossOrigin`）。別のドメインでは Related Origin Requests を使う
- **頼んでいない拡張の結果は、断らずに無視する。** iam は拡張を使わない
- attestation は既定で求めない（`none`）。フィーチャー `passkey_attestation` で、証明書の連なりと認証器のモデルを確かめる（ADR 0096）
