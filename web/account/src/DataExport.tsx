import { Button, Panel, useToast } from "@imohiyoko/ui";
import { useState } from "react";
import { api, type DataExport as Exported } from "./api";
import { t } from "./i18n";

/** 応答をブラウザのファイルとして保存する（サーバーには残らない）。 */
function save(data: Exported) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `iam-data-${data.generated_at.slice(0, 10)}.json`;
  a.click();
  // すぐに消すと、保存が始まる前に無くなるブラウザがある
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** 本人のデータの書き出し（フィーチャー data_export。ADR 0160）。 */
export function DataExport() {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  return (
    <Panel title={t("データの書き出し")}>
      <p>
        {t("このアカウントについて保存している情報を、1 つの JSON ファイルにまとめて保存します。メールアドレス、認証手段、ログイン中の端末、所属、アクセス履歴などが入ります。")}
      </p>
      <p>
        {t("パスワードや鍵は入りませんが、個人情報が含まれます。ほかの人と共有している端末では保存しないでください。ログインから時間がたっているときは、もう一度ログインを求めます。")}
      </p>
      <Button
        isDisabled={busy}
        onPress={async () => {
          setBusy(true);
          try {
            save(await api<Exported>("POST", "/me/data-export"));
            toast(t("データを書き出しました。"));
          } catch (e) {
            toast(e instanceof Error ? e.message : t("データを書き出せませんでした。"));
          } finally {
            setBusy(false);
          }
        }}
      >
        {busy ? t("書き出しています…") : t("データを書き出す")}
      </Button>
    </Panel>
  );
}
