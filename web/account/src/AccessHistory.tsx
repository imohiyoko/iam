import { DataTable, ErrorNotice, Panel, Select, Status, Tag, formatDayTime, query, useCursorList } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState } from "react";
import { listAccessHistory, type AccessHistoryEntry } from "./api";
import { KIND_LABELS, networkText, placeText } from "./format";

/** 絞り込みの選択肢と、API の問い合わせの対応。 */
const FILTERS: Record<string, { label: string; params: Record<string, string | boolean> }> = {
  all: { label: "すべて", params: {} },
  login: { label: "ログイン", params: { kind: "login" } },
  service: { label: "サービスの利用", params: { kind: "service" } },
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
        {e.unusual && e.kind !== "anomaly" && <Status kind="warn">普段と違う</Status>}
        {e.kind === "anomaly" && <Status kind="warn">確認してください</Status>}
        {e.proxy && <Status kind="warn">運営者が代わりに操作</Status>}
      </>
    ),
  },
  { id: "service", name: "サービス", render: (e) => e.client_name || e.client_id || "" },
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

/** 本人のアクセス履歴（ADR 0132）。新しい順に、地域・回線・ブラウザ付きで見せる。 */
export function AccessHistory() {
  const [filter, setFilter] = useState("all");
  const list = useCursorList(
    (after) => listAccessHistory(query({ ...FILTERS[filter].params, limit: 50, after })),
    [filter],
  );

  return (
    <Panel title="アクセス履歴">
      <p>
        いつ・どのサービスを・どこから使ったかを新しい順に出します。身に覚えのない行があれば、パスワードや passkey
        を見直してください。履歴は数秒遅れて出ます。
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
          columns={columns}
          rows={list.items}
          emptyText={list.isLoading ? "読み込んでいます…" : "まだ履歴がありません。"}
          onLoadMore={list.hasMore ? list.loadMore : undefined}
          isLoadingMore={list.isLoadingMore}
          loadMoreLabel="もっと見る"
        />
      )}
    </Panel>
  );
}
