import { DataTable, ErrorNotice, Panel, Select, Status, Tag, formatDayTime, query, useCursorList } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useCallback, useEffect, useMemo, useState } from "react";
import { DeviceBlocks } from "./DeviceBlocks";
import { AnswerTag, RiskActions } from "./RiskActions";
import { RowActions } from "./RowActions";
import { api, listAccessHistory, type AccessHistoryEntry, type MySession } from "./api";
import { KIND_LABELS, networkText, placeText } from "./format";

/** 絞り込みの選択肢と、API の問い合わせの対応。 */
const FILTERS: Record<string, { label: string; params: Record<string, string | boolean> }> = {
  all: { label: "すべて", params: {} },
  login: { label: "ログイン", params: { kind: "login" } },
  service: { label: "サービスの利用", params: { kind: "service" } },
  risk: { label: "ほかのサービスからの知らせ", params: { kind: "risk" } },
  unusual: { label: "普段と違うものだけ", params: { unusual: true } },
  proxy: { label: "本人以外（運営者）の操作だけ", params: { proxy: true } },
};

const columns: DataColumn<AccessHistoryEntry>[] = [
  { id: "occurred_at", name: "日時", isRowHeader: true, render: (e) => formatDayTime(e.occurred_at) },
  {
    id: "kind",
    name: "種類",
    render: (e) => (
      <>
        <Tag>{KIND_LABELS[e.kind]}</Tag>
        {e.unusual && e.kind !== "anomaly" && e.kind !== "risk" && <Status kind="warn">普段と違う</Status>}
        {(e.kind === "anomaly" || (e.kind === "risk" && !e.answer)) && <Status kind="warn">確認してください</Status>}
        <AnswerTag entry={e} />
        {e.proxy && <Status kind="warn">運営者が代わりに操作</Status>}
      </>
    ),
  },
  { id: "service", name: "サービス", render: (e) => e.client_name || e.client_id || e.source || "" },
  {
    id: "place",
    name: "場所",
    render: (e) => {
      const place = placeText(e);
      if (!place) return "";
      return e.location_inherited ? `${place}（ログインしたときの場所）` : place;
    },
  },
  { id: "network", name: "回線", render: networkText },
  { id: "browser", name: "ブラウザ", render: (e) => e.browser ?? "" },
];

/**
 * 本人のアクセス履歴（ADR 0132）。新しい順に、地域・回線・ブラウザ付きで見せる。
 * 今も有効なログインの行からは、ログアウトさせるか「自分ではない」と報告できる（ADR 0133）。
 */
export function AccessHistory() {
  const [filter, setFilter] = useState("all");
  // 操作の後に、履歴・セッション・締め出した端末を読み直すための値
  const [version, setVersion] = useState(0);
  const refresh = useCallback(() => setVersion((v) => v + 1), []);
  const list = useCursorList(
    (after) => listAccessHistory(query({ ...FILTERS[filter].params, limit: 50, after })),
    [filter, version],
  );
  // 系列（sid）ごとの今も有効なセッション。読めなければ操作を出さない（null）
  const [sessions, setSessions] = useState<Map<string, MySession> | null>(null);
  useEffect(() => {
    api<{ sessions: MySession[] }>("GET", "/me/sessions").then(
      (r) => setSessions(new Map(r.sessions.filter((s) => s.sid).map((s) => [s.sid!, s]))),
      () => setSessions(null),
    );
  }, [version]);

  // 読み込んだ中で答えた知らせ（答えの行の answer_for）
  const answered = useMemo(() => new Set(list.items.flatMap((e) => (e.answer_for ? [e.answer_for] : []))), [list.items]);

  const allColumns = useMemo<DataColumn<AccessHistoryEntry>[]>(
    () =>
      sessions
        ? [
            ...columns,
            {
              id: "actions",
              name: "操作",
              render: (e) =>
                e.kind === "risk" ? (
                  <RiskActions entry={e} answered={answered.has(e.id)} onDone={refresh} />
                ) : (
                  <RowActions entry={e} session={e.sid ? sessions.get(e.sid) : undefined} onDone={refresh} />
                ),
            },
          ]
        : columns,
    [sessions, refresh, answered],
  );

  return (
    <>
      <Panel title="アクセス履歴">
        <p>
          {"いつ・どのサービスを・どこから使ったかを新しい順に出します。" +
            "身に覚えのないログインが今も続いていれば、その行の「自分ではない」で終わらせ、パスワードや passkey を見直してください。" +
            "ほかのサービスから「いつもと違う使い方」の知らせが届いたときは、自分の操作だったかどうかを答えてください。" +
            "履歴は数秒遅れて出ます。"}
        </p>
        <Select
          label="表示する種類"
          options={Object.entries(FILTERS).map(([value, f]) => ({ value, label: f.label }))}
          value={filter}
          onChange={setFilter}
        />
        {list.error ? (
          <ErrorNotice error={list.error} onRetry={list.reload} />
        ) : (
          <DataTable
            label="アクセス履歴"
            columns={allColumns}
            rows={list.items}
            emptyText={list.isLoading ? "読み込んでいます…" : "まだ履歴がありません。"}
            onLoadMore={list.hasMore ? list.loadMore : undefined}
            isLoadingMore={list.isLoadingMore}
            loadMoreLabel="もっと見る"
          />
        )}
      </Panel>
      <DeviceBlocks version={version} onChange={refresh} />
    </>
  );
}
