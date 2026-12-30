import { Button, DataTable, ErrorNotice, Panel, Select, Status, Tag, TextField, formatDayTime, hashHref, query, useCursorList } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState, type FormEvent } from "react";
import { listUsers, type UserSummary } from "./api";
import { t } from "./i18n";

const STATUSES: { value: string; label: string }[] = [
  { value: "", label: t("すべて") },
  { value: "active", label: t("使える（停止中でない）") },
  { value: "suspended", label: t("停止中") },
  { value: "deleted", label: t("削除済み") },
  { value: "merged", label: t("統合済み") },
];

/** 一覧の状態の表示。停止・削除の予定・リーガルホールドを並べる。 */
export function UserState({ u }: { u: UserSummary }) {
  return (
    <>
      {u.status === "deleted" ? (
        <Tag>{t("削除済み")}</Tag>
      ) : u.status === "merged" ? (
        <Tag>{t("統合済み")}</Tag>
      ) : u.suspended ? (
        <Status kind="warn">{t("停止中")}</Status>
      ) : (
        <Status kind="ok">{t("使える")}</Status>
      )}
      {u.deletion_scheduled_at && <Status kind="warn">{t("削除の予定 {deletion_scheduled_at}", { deletion_scheduled_at: formatDayTime(u.deletion_scheduled_at) })}</Status>}
      {u.legal_hold && <Tag>{t("リーガルホールド")}</Tag>}
    </>
  );
}

const columns: DataColumn<UserSummary>[] = [
  {
    id: "id",
    name: t("ユーザー ID"),
    isRowHeader: true,
    render: (u) => (
      <a href={hashHref("user", u.id)}>
        <code>{u.id}</code>
      </a>
    ),
  },
  { id: "state", name: t("状態"), render: (u) => <UserState u={u} /> },
  { id: "org", name: t("管理する会社"), render: (u) => u.managed_by_org_id ?? "" },
  { id: "created_at", name: t("登録"), render: (u) => formatDayTime(u.created_at) },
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
    <Panel title={t("ユーザー::list")}>
      <form className="iam-search" onSubmit={search}>
        <TextField label={t("メールアドレス（完全一致）")} type="email" value={email} onChange={setEmail} />
        <Select label={t("状態")} options={STATUSES} value={status} onChange={setStatus} />
        <Button type="submit" variant="primary">{t("検索")}</Button>
      </form>
      {list.error ? (
        <ErrorNotice error={list.error} onRetry={list.reload} />
      ) : (
        <DataTable
          label={t("ユーザー::list")}
          columns={columns}
          rows={list.items}
          emptyText={list.isLoading ? t("読み込んでいます…") : t("見つかりませんでした。")}
          onLoadMore={list.hasMore ? list.loadMore : undefined}
          isLoadingMore={list.isLoadingMore}
          loadMoreLabel={t("もっと見る")}
        />
      )}
    </Panel>
  );
}
