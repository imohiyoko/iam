import { Button, DataTable, ErrorNotice, Panel, Status, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { api, type TermsAcceptance, type TermsDocument, type TermsStatus } from "./api";
import { t } from "./i18n";

function link(d: { title: string; url: string }) {
  return (
    <a href={d.url} target="_blank" rel="noopener noreferrer">
      {d.title}
    </a>
  );
}

const history: DataColumn<TermsAcceptance>[] = [
  { id: "accepted_at", name: t("同意した日時"), isRowHeader: true, render: (a) => formatDayTime(a.accepted_at) },
  { id: "title", name: t("文書"), render: link },
  { id: "version", name: t("版"), render: (a) => a.version },
];

/** 規約の今の版と、本人の同意の記録（フィーチャー terms。ADR 0158）。同意は本人が版ごとにボタンで行う。 */
export function Terms({ status, onChange }: { status: TermsStatus; onChange: () => Promise<void> }) {
  const toast = useToast();
  const columns: DataColumn<TermsDocument>[] = [
    { id: "title", name: t("文書"), isRowHeader: true, render: link },
    { id: "version", name: t("版"), render: (d) => d.version },
    { id: "effective_at", name: t("効き始めた日時"), render: (d) => formatDayTime(d.effective_at) },
    {
      id: "state",
      name: t("同意"),
      render: (d) =>
        d.accepted_at ? (
          <Status kind="ok">{t("{accepted_at} に同意しました", { accepted_at: formatDayTime(d.accepted_at) })}</Status>
        ) : (
          <Button
            variant="quiet"
            onPress={async () => {
              try {
                await api("POST", at("/me/terms", d.id, ":accept"));
                toast(t("同意を記録しました。"));
              } catch (e) {
                toast(e instanceof Error ? e.message : t("同意を記録できませんでした。"));
              }
              // 失敗したとき（版が変わったなど）も、今の版を読み直す
              await onChange();
            }}
          >
            {t("「{title}」に同意する", { title: d.title })}
          </Button>
        ),
    },
  ];
  return (
    <>
      <Panel title={t("規約")}>
        <p>{t("文書を開いて内容を読み、同意できるときにボタンを押してください。どの版に同意したかを記録します。")}</p>
        <DataTable label={t("規約")} columns={columns} rows={status.documents} emptyText={t("今は同意をお願いする文書はありません。")} />
      </Panel>
      <Panel title={t("これまでの同意")}>
        <DataTable label={t("これまでの同意")} columns={history} rows={status.acceptances} emptyText={t("まだ同意の記録がありません。")} />
      </Panel>
    </>
  );
}

/** 規約を読めなかったとき。 */
export function TermsError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return (
    <Panel title={t("規約")}>
      <ErrorNotice error={error} onRetry={onRetry} />
    </Panel>
  );
}
