# 0137. Org の人事システムからの入社・異動・退職は、Org のサービスアカウントで呼ぶ SCIM 2.0 のサーバーで受け、SCIM で作ったものだけを扱わせる

- 状態: 承認
- 日付: 2026-12-27
- 関連: [design.md](../design.md) 11.3、[0064](0064-authz-roles-groups-check.md)、[0076](0076-org-managed-users.md)、[0077](0077-org-sso.md)、
  [0089](0089-enterprise-full-scope.md)、[0102](0102-ldap.md)、issue #236

## 背景

従業員の入社・異動・退職の元になるのは人事システムで、IAM の所属と権限はそれに遅れずに従ってほしい。退職した人の権限が残ることと、
異動の前の権限が残ることが、手で合わせる運用でいちばん起きやすい事故である。LDAP の同期（0102）は社内のディレクトリを読みに行く形で、
SaaS の人事システムや ID 管理のサービスには使えない。それらが話す標準は SCIM 2.0（RFC 7643・7644）である。

IAM は複数の Org（会社）が 1 つの realm に同居する。ある会社の人事システムが、ほかの会社の人や、その会社に所属しているだけの個人の
アカウントに触れてはならない。

## 決定

フィーチャー `scim`（既定オフ。`org`・`org_managed_users`・`service_accounts` に依存）で、公開 API のリスナーの `/scim/v2` に
SCIM 2.0 のサーバーを置く。オフなら 404。

### 呼び出し元と Org

- 呼び出し元は **Org のサービスアカウント**（API キーかアクセストークン。DPoP に結び付けたトークンはその証明も）。扱う Org は
  サービスアカウントの Org で決まり、URL にも本文にも Org を書く場所が無い。取り違えて（または狙って）別の Org を指すことができない
- realm のサービスアカウントは、`realm:owner` でも使えない
- 権限は `org:provision`。組み込みのロールでは owner だけが持ち、owner が独自のロールにしてサービスアカウントに付与する。
  Group の操作は、今までの Group の管理と同じ検査（`org:groups`、付与された IAM の権限を持っていること）も通す。人事システムの鍵で、
  自分の持たない権限の Group に人を入れることはできない

### 見えるもの

- SCIM から見え、変えられるのは、**SCIM で作った（引き取った）ものだけ**。対応を `authn_scim_resources`（Org・種類・内部 ID・
  `externalId`）に置く。`id` は IAM の公開 ID
- 管理者が手で作った Group、手で足した所属、招待で入ったメンバーは見えず、同期で消えない。同じ名前の Group は `409`
- 管理者が除名した・管理を手放した・Group を消したときは、対応も一緒に消える

### 入社（POST Users）

- `userName` はメールアドレスで、**ドメインを Org が証明済み**のものに限る（違えば `400 invalidValue`）。Org 専用 SSO での登録と同じく、
  ドメインの証明を根拠にメールを確認済み（`verified_via: sso`）とし、管理ユーザーとメンバー（`member`）にする。Quota と
  `pre_registration` のフックも効く
- アドレスを既に使っている人は、この Org の active なメンバーで管理ユーザーのときだけ引き取る。個人ユーザーは `409` で、黙って取り込まない
  （招待し、本人が管理を受け入れてから。0076）
- `userName` は後から変えられない（`mutability`）。氏名・部署などの属性は受け取っても**保存せず、返さない**。`externalId`（社員番号）は
  突き合わせに要るので保存するが、監査ログには出さない

### 異動（Groups）

- 部署や役割を Group で表し、所属の付け替えで権限が変わる。`authz:check` には確定した直後から効く
- 1 つの要求で足す・指定する所属は 1000 人まで。`members` に無い項目は「変えない」、空の配列は「すべて外す」

### 退職・休職

- `active: false` は、Membership の停止（`customer_request`）。その Org の権限はすぐに効かなくなり、所属と Group は残るので、復職
  （`active: true`）で元に戻る。SCIM が解けるのは SCIM が付けた停止だけで、管理者や運営者の停止は解けない。返す `active` は、
  ほかの停止や有効期間も含めて今使えるかを表す
- `DELETE` は除名。管理を手放し、個人ユーザーに戻す（0076）。`pre_membership_end` のフックが止めれば `409`。人事システムの多くは
  退職で `active: false` を送り、`DELETE` は送らない
- owner は止められず、外せない（`403`）。鍵が漏れても、Org を管理する人を締め出せない

### 対応する範囲

- `eq` だけのフィルター（User は `userName`・`emails.value`・`externalId`・`id`、Group は `displayName`・`externalId`・`id`）、
  `startIndex`・`count`（100 件まで）、PATCH の add・replace・remove、`members[value eq "…"]`、`attributes`・`excludedAttributes` の
  `members`。Microsoft Entra ID の送る形（`"False"`、大文字で始まる op）も受ける
- 一括（Bulk）・並べ替え・ETag・パスワードの変更は対応しない（ServiceProviderConfig に示す）

## 結果

- 会社ごとに、人事システムと IAM を 1 つの鍵でつなげる。操作は監査ログに、サービスアカウントを主体として残る
  （`org.member.provisioned`、`membership.suspended`、`group.member_added` など）
- `DELETE` の後に同じアドレスで作り直すと `409` になる（個人ユーザーに戻っているため）。戻すには招待する。復職がありうるなら
  `active: false` を使う
- 退職した人の個人ユーザーのアカウントは残る。Org のものは見えないが、アカウントを消すのは本人か、owner による管理ユーザーの削除
- 止まっている人は Group に入れられない（`400`）。止まる前からの所属は残る
- アドレスを保存しない構成（`index_only`）では `userName` を返せないので、`501` にする
- 無効化は対応を消して完了する。ユーザー・Group・SCIM による停止は残り、管理者が扱う
- 回数の上限は設けていない。鍵が要り、要求の大きさと件数に上限があるため。必要になればサービスアカウントごとに足す
- 後続：SCIM のクライアント（連携先へ送り出す）、`userName` の変更、属性の対応付け、Org の管理者がサービスアカウントを作る口（#239）
