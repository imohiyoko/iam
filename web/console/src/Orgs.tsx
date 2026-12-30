import {
  Button,
  ConfirmDialog,
  DataTable,
  ErrorNotice,
  FormDialog,
  Panel,
  Select,
  Status,
  Tag,
  TextField,
  at,
  formatDayTime,
  hashHref,
  query,
  useCursorList,
  useToast,
} from "@imohiyoko/ui";
import type { DataColumn, FormValues } from "@imohiyoko/ui";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { api, listMemberships, listOrgs, resolveUser, type Membership, type Org } from "./api";
import { t } from "./i18n";

const STATUSES = [
  { value: "", label: t("すべて") },
  { value: "active", label: t("使える（停止中でない）") },
  { value: "suspended", label: t("停止中") },
  { value: "deleted", label: t("削除済み") },
];

const KINDS = [
  { value: "shared", label: t("会社") },
  { value: "personal", label: t("個人用") },
];

const ROLES: Record<string, string> = { owner: t("持ち主"), admin: t("管理者"), member: t("メンバー") };

function OrgState({ o }: { o: Org }) {
  if (o.deleted_at) return <Tag>{t("削除済み {deleted_at}", { deleted_at: formatDayTime(o.deleted_at) })}</Tag>;
  if (o.deletion_scheduled_at) return <Status kind="warn">{t("削除の予定 {deletion_scheduled_at}", { deletion_scheduled_at: formatDayTime(o.deletion_scheduled_at) })}</Status>;
  return <>{o.kind === "personal" ? <Tag>{t("個人用")}</Tag> : ""}</>;
}

const columns: DataColumn<Org>[] = [
  { id: "name", name: t("名前"), isRowHeader: true, render: (o) => <a className="iam-name" href={hashHref("org", o.id)}>{o.name || o.id}</a> },
  { id: "id", name: "ID", render: (o) => <code>{o.id}</code> },
  { id: "state", name: t("状態"), render: (o) => <OrgState o={o} /> },
  { id: "created_at", name: t("登録"), render: (o) => formatDayTime(o.created_at) },
];

/** 会社（Org）の検索と作成（管理 API の /v1/admin/orgs。ADR 0097）。名前は前方一致で、大文字と小文字を区別する。 */
export function Orgs() {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("shared");
  const [status, setStatus] = useState("");
  const [filter, setFilter] = useState({ name: "", kind: "shared", status: "" });
  const toast = useToast();
  const list = useCursorList(
    (after) => listOrgs(query({ name_prefix: filter.name, kind: filter.kind, status: filter.status, limit: 50, after })),
    [filter],
  );
  function search(e: FormEvent) {
    e.preventDefault();
    setFilter({ name: name.trim(), kind, status });
  }
  async function create(v: FormValues) {
    const o = await api<Org>("POST", "/orgs", { name: v.name, owner_id: await resolveUser(String(v.owner)) });
    toast(t("作りました"));
    location.hash = hashHref("org", o.id);
  }

  return (
    <Panel
      title={t("会社::list")}
      action={
        <FormDialog
          title={t("会社を作る")}
          intro={t("会社を作り、持ち主を決めます。持ち主は、本人の画面や連携するアプリから、メンバーの招待などをできるようになります。")}
          fields={[
            { key: "name", label: t("会社の名前"), required: true, wide: true, maxLength: 100 },
            {
              key: "owner",
              label: t("持ち主のメールアドレスかユーザー ID"),
              required: true,
              wide: true,
              maxLength: 254,
              description: t("この iam に登録済みの人"),
            },
          ]}
          saveLabel={t("作る")}
          onSave={create}
          trigger={<Button variant="primary">{t("作る")}</Button>}
        />
      }
    >
      <form className="iam-search" onSubmit={search}>
        <TextField label={t("名前の初め")} value={name} onChange={setName} maxLength={400} />
        <Select label={t("種類")} options={KINDS} value={kind} onChange={setKind} />
        <Select label={t("状態")} options={STATUSES} value={status} onChange={setStatus} />
        <Button type="submit" variant="primary">{t("検索")}</Button>
      </form>
      {list.error ? (
        <ErrorNotice error={list.error} onRetry={list.reload} />
      ) : (
        <DataTable
          label={t("会社::list")}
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

const memberColumns: DataColumn<Membership>[] = [
  { id: "user_id", name: t("ユーザー ID"), isRowHeader: true, render: (m) => <a href={hashHref("user", m.user_id)}>{m.user_id}</a> },
  { id: "role", name: t("役割"), render: (m) => ROLES[m.role] ?? m.role },
  {
    id: "status",
    name: t("状態"),
    render: (m) => (m.status === "active" ? <Status kind="ok">{t("所属中")}</Status> : <Tag>{m.status === "invited" ? t("招待中") : t("終了")}</Tag>),
  },
  { id: "valid_until", name: t("期限"), render: (m) => (m.valid_until ? formatDayTime(m.valid_until) : "") },
  { id: "created_at", name: t("登録"), render: (m) => formatDayTime(m.created_at) },
];

/** 会社の詳細。メンバーの一覧と、削除・削除の取り消し。 */
export function OrgDetail({ id }: { id: string }) {
  const [org, setOrg] = useState<Org | null>(null);
  const [error, setError] = useState<unknown>(null);
  const toast = useToast();
  const load = useCallback(() => {
    setError(null);
    api<Org>("GET", at("/orgs", id)).then(setOrg, setError);
  }, [id]);
  useEffect(load, [load]);
  const members = useCursorList((after) => listMemberships(id, query({ limit: 50, after })), [id]);

  if (error) return <ErrorNotice error={error} onRetry={load} back={{ href: hashHref("orgs"), label: t("会社の一覧へ戻る") }} />;
  if (!org) return <p>{t("読み込んでいます…")}</p>;
  return (
    <>
      <p className="iam-links">
        <a href={hashHref("orgs")}>{t("会社の一覧へ戻る")}</a>
        <a href={hashHref("audit", undefined, { target_id: org.id })}>{t("この会社の監査ログ")}</a>
      </p>
      <Panel title={org.name || t("個人用")}>
        <dl className="iam-facts">
          <dt>ID</dt>
          <dd>
            <code>{org.id}</code>
          </dd>
          {(org.deleted_at || org.deletion_scheduled_at) && (
            <>
              <dt>{t("状態")}</dt>
              <dd>
                <OrgState o={org} />
              </dd>
            </>
          )}
          {org.personal_owner_id && (
            <>
              <dt>{t("持ち主")}</dt>
              <dd>
                <a href={hashHref("user", org.personal_owner_id)}>{org.personal_owner_id}</a>
              </dd>
            </>
          )}
          {org.parent_id && (
            <>
              <dt>{t("親の会社")}</dt>
              <dd>
                <a href={hashHref("org", org.parent_id)}>{org.parent_id}</a>
              </dd>
            </>
          )}
          {(org.valid_from || org.valid_until) && (
            <>
              <dt>{t("使える期間")}</dt>
              <dd>{t("{from} 〜 {until}", { from: org.valid_from ? formatDayTime(org.valid_from) : "", until: org.valid_until ? formatDayTime(org.valid_until) : "" })}</dd>
            </>
          )}
          <dt>{t("登録")}</dt>
          <dd>{formatDayTime(org.created_at)}</dd>
        </dl>
      </Panel>

      <Panel title={t("メンバー")}>
        {members.error ? (
          <ErrorNotice error={members.error} onRetry={members.reload} />
        ) : (
          <DataTable
            label={t("メンバー")}
            columns={memberColumns}
            rows={members.items}
            emptyText={members.isLoading ? t("読み込んでいます…") : t("いません。")}
            onLoadMore={members.hasMore ? members.loadMore : undefined}
            isLoadingMore={members.isLoadingMore}
            loadMoreLabel={t("もっと見る")}
          />
        )}
      </Panel>

      {org.kind === "shared" && !org.deleted_at && (
        <Panel title={t("削除")}>
          {org.deletion_scheduled_at ? (
            <>
              <p>{t("{deletion_scheduled_at} に削除します。それまでは取り消せます。", { deletion_scheduled_at: formatDayTime(org.deletion_scheduled_at) })}</p>
              <ConfirmDialog
                trigger={<Button>{t("削除を取り消す")}</Button>}
                title={t("削除を取り消す")}
                confirmLabel={t("取り消す")}
                cancelLabel={t("閉じる")}
                onConfirm={async () => {
                  setOrg(await api<Org>("POST", at("/orgs", id, ":cancel-deletion")));
                  toast(t("削除を取り消しました"));
                }}
              >
                {t("この会社を、削除せずに残します。")}
              </ConfirmDialog>
            </>
          ) : (
            <ConfirmDialog
              trigger={<Button variant="danger">{t("会社を削除する")}</Button>}
              title={t("会社を削除する")}
              confirmLabel={t("削除する")}
              tone="danger"
              onConfirm={async () => {
                const o = await api<Org>("POST", at("/orgs", id, ":delete"), {});
                setOrg(o);
                members.reload();
                toast(o.deleted_at ? t("削除しました") : t("削除の予定を入れました"));
              }}
            >
              {t("「{name}」を、猶予の期間の後に削除します。その間は、この画面で取り消せます。猶予の期間が 0 のサーバーでは、すぐに削除されて元に戻せません。", { name: org.name })}
            </ConfirmDialog>
          )}
        </Panel>
      )}
    </>
  );
}
