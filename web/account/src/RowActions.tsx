import { Button, ConfirmDialog, Tag, at, useToast } from "@imohiyoko/ui";
import { api, type AccessHistoryEntry, type MySession } from "./api";
import { t } from "./i18n";

export interface RowActionsProps {
  entry: AccessHistoryEntry;
  /** 行のログインの系列の、今も有効なセッション。無ければ終わっている。 */
  session: MySession | undefined;
  /** 操作の後に、一覧とセッションを読み直す。 */
  onDone: () => void;
}

/**
 * 履歴の行からの操作（ADR 0133）：その系列を終わらせる（失効）か、「自分ではない」と報告して系列を切り、端末を締め出す。
 * 本人以外（運営者）の操作の行と、系列の分からない行には出さない。判定（直近の認証・前からの認証手段）は API がする。
 */
export function RowActions({ entry, session, onDone }: RowActionsProps) {
  const toast = useToast();
  if (entry.proxy || !entry.sid) return null;
  if (!session) return <span>{t("終了済み")}</span>;
  if (session.current) return <Tag kind="ok">{t("このブラウザ")}</Tag>;

  return (
    <span className="iam-row-actions">
      <ConfirmDialog
        trigger={<Button variant="quiet">{t("ログアウトさせる")}</Button>}
        title={t("このログインを終わらせますか")}
        confirmLabel={t("ログアウトさせる")}
        onConfirm={async () => {
          await api("POST", at("/me/sessions", session.id, ":revoke"));
          toast(t("ログアウトさせました。"));
          onDone();
        }}
      >
        {t("このログインで使っているブラウザやアプリは、もう一度ログインするまで使えなくなります。")}
      </ConfirmDialog>
      <ConfirmDialog
        trigger={<Button variant="danger">{t("自分ではない")}</Button>}
        title={t("自分ではないログインとして報告しますか")}
        confirmLabel={t("報告して締め出す")}
        tone="danger"
        onConfirm={async () => {
          await api("POST", at("/me/sessions", session.id, ":report"), { block_device: true });
          toast(t("報告しました。このログインを終わらせ、その端末を締め出しました。"));
          onDone();
        }}
      >
        {t("このログインを終わらせ、その端末からはこのアカウントに入れないようにします（解除は「締め出した端末」からできます）。確認済みのメールアドレスにお知らせを送ります。続けて、パスワードや passkey を見直してください。")}
      </ConfirmDialog>
    </span>
  );
}
