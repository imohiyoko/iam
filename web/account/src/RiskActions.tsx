import { Button, ConfirmDialog, Tag, at, useToast } from "@imohiyoko/ui";
import { api, type AccessHistoryEntry } from "./api";
import { t } from "./i18n";

export interface RiskActionsProps {
  entry: AccessHistoryEntry;
  /** 読み込んだ履歴の中に、この知らせへの答えの行があるか。 */
  answered: boolean;
  /** 答えた後に、一覧を読み直す。 */
  onDone: () => void;
}

/**
 * ほかのサービスから届いた「いつもと違う使い方」の知らせへの答え（ADR 0150）。
 * 「自分だ」は直近の認証と、前から持っていた認証手段でのログインが要る（判定は API がする。乗っ取った人が点数を下げられないように）。
 * 「自分ではない」は点数をそのままにして送ってきたサービスに知らせる。答えの行と、答え済みの知らせには出さない。
 */
export function RiskActions({ entry, answered, onDone }: RiskActionsProps) {
  const toast = useToast();
  if (entry.answer) return null;
  if (answered) return <span>{t("答え済み")}</span>;
  const from = entry.source ? t("「{source}」", { source: entry.source }) : t("ほかのサービス");

  return (
    <span className="iam-row-actions">
      <ConfirmDialog
        trigger={<Button variant="quiet">{t("自分だ")}</Button>}
        title={t("自分の操作だったと答えますか")}
        confirmLabel={t("自分だと答える")}
        onConfirm={async () => {
          await api("POST", at("/me/access-history", entry.id, ":confirm"));
          toast(t("{from}に、自分の操作だったと知らせました。", { from }));
          onDone();
        }}
      >
        {t("{from}で、いつもと違う使い方がありました。自分の操作なら、その使い方をいつものものとして覚えてもらい、注意の印を外します。確かめるため、前から使っている認証手段（passkey など）でログインし直してもらうことがあります。", { from })}
      </ConfirmDialog>
      <ConfirmDialog
        trigger={<Button variant="danger">{t("自分ではない")}</Button>}
        title={t("自分の操作ではないと答えますか")}
        confirmLabel={t("自分ではないと答える")}
        tone="danger"
        onConfirm={async () => {
          await api("POST", at("/me/access-history", entry.id, ":deny"));
          toast(t("{from}に知らせました。続けて、身に覚えのないログインを「自分ではない」で終わらせ、パスワードや passkey を見直してください。", { from }));
          onDone();
        }}
      >
        {t("{from}に、自分の操作ではなかったと知らせます。注意の印はそのまま残ります。身に覚えのないログインが続いていれば、ログインの行の「自分ではない」で終わらせてください。", { from })}
      </ConfirmDialog>
    </span>
  );
}

/** 答えの行の印。 */
export function AnswerTag({ entry }: { entry: AccessHistoryEntry }) {
  if (entry.answer === "confirmed") return <Tag kind="ok">{t("自分だと答えた")}</Tag>;
  if (entry.answer === "denied") return <Tag>{t("自分ではないと答えた")}</Tag>;
  return null;
}
