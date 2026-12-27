import { Button, DataTable, ErrorNotice, Panel, Select, Status, Tag, TextField, formatDayTime, hashHref, query, useCursorList } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState, type FormEvent } from "react";
import { listUsers, type UserSummary } from "./api";

const STATUSES: { value: string; label: string }[] = [
  { value: "", label: "すべて" },
  { value: "active", label: "使える（停止中でない）" },
  { value: "suspended", label: "停止中" },
  { value: "deleted", label: "削除済み" },
  { value: "merged", label: "統合済み" },
];

/** 一覧の状態の表示。停止・削除の予定・リーガルホールドを並べる。 */
export function UserState({ u }: { u: UserSummary }) {
  return (
    <>
      {u.status === "deleted" ? (
        <Tag>削除済み</Tag>
      ) : u.status === "merged" ? (
        <Tag>統合済み</Tag>
      ) : u.suspended ? (
        <Status kind="warn">停止中</Status>
      ) : (
        <Status kind="ok">使える</Status>
      )}
      {u.deletion_scheduled_at && <Status kind="warn">{"削除の予定 " + formatDayTime(u.deletion_scheduled_at)}</Status>}
      {u.legal_hold && <Tag>リーガルホールド</Tag>}
    </>
  );
}

const columns: DataColumn<UserSummary>[] = [
  {
    id: "id",
    name: "ユーザー ID",
    isRowHeader: true,
    render: (u) => (
      <a href={hashHref("user", u.id)}>
        <code>{u.id}</code>
      </a>
    ),
  },
  { id: "state", name: "状態", render: (u) => <UserState u={u} /> },
  { id: "org", name: "管理する Org", render: (u) => u.managed_by_org_id ?? "" },
  { id: "created_at", name: "登録", render: (u) => formatDayTime(u.created_at) },
];

/**
 * ユーザーの検索（管理 API の GET /v1/admin/users。ADR 0097）。メールアドレスは完全一致で引く（部分一致はしない）。
 * 一覧にはメールアドレスを出さない（API が返さない）。
 */
export function Users() {
  const [email, setEmail] = useState("");
  const [status, setStatus] = useState("");
  const [filter, setFilter] = useState<{ email: string; status: string }>({ email: "", status: "" });
  const list = useCursorList(
    (after) => listUsers(query({ email: filter.email || undefined, status: filter.status || undefined, limit: 50, after })),
    [filter],
  );
  function search(e: FormEvent) {
    e.preventDefault();
    setFilter({ email: email.trim(), status });
  }

  return (
    <Panel title="ユーザー">
      <form className="iam-search" onSubmit={search}>
        <TextField label="メールアドレス（完全一致）" type="email" value={email} onChange={setEmail} />
        <Select label="状態" options={STATUSES} value={status} onChange={setStatus} />
        <Button type="submit" variant="primary">検索</Button>
      </form>
      {list.error ? (
        <ErrorNotice error={list.error} onRetry={list.reload} />
      ) : (
        <DataTable
          label="ユーザー"
          columns={columns}
          rows={list.items}
          emptyText={list.isLoading ? "読み込んでいます…" : "見つかりませんでした。"}
          onLoadMore={list.hasMore ? list.loadMore : undefined}
          isLoadingMore={list.isLoadingMore}
          loadMoreLabel="もっと見る"
        />
      )}
    </Panel>
  );
}
