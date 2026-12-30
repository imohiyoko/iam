import { Button, ConfirmDialog, DataTable, ErrorNotice, FormDialog, Panel, Tag, at, formatDayTime, hashHref, useToast } from "@imohiyoko/ui";
import type { DataColumn, FormField, FormValues } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { api, lines, listRoles, resolveUser, type Role, type RoleBinding } from "./api";
import { endOfDay } from "./time";

/** 組み込みの運営者ロールの説明。中身は API の permissions で決まる。 */
const BUILTIN: Record<string, string> = {
  "realm:owner": "持ち主（すべての操作）",
  "realm:admin": "管理者（ユーザーと会社の管理）",
  "realm:security": "セキュリティ（監査ログ、停止、セッションの失効）",
  "realm:support": "サポート（見ることと、ログインの復旧）",
  "realm:billing": "支払い（契約と、支払いによる停止）",
};

export const roleLabel = (id: string, roles: Role[] = []) =>
  BUILTIN[id] ? `${BUILTIN[id]} ${id}` : (roles.find((r) => r.id === id)?.name ?? id);

const TYPES = [
  { value: "user", label: "人" },
  { value: "group", label: "グループ" },
  { value: "service_account", label: "プログラム（サービスアカウント）" },
];

/** 権限を渡すダイアログ。user を渡せば、その人に渡す。 */
export function GrantDialog({ roles, user, onDone }: { roles: Role[]; user?: string; onDone: () => void }) {
  const toast = useToast();
  const assignable = roles.filter((r) => r.assignable);
  const fields: FormField[] = [
    {
      key: "role",
      label: "ロール",
      type: "select",
      required: true,
      wide: true,
      options: assignable.map((r) => ({ value: r.id, label: roleLabel(r.id, roles) })),
    },
  ];
  if (!user)
    fields.push(
      { key: "type", label: "種類", type: "select", required: true, value: "user", options: TYPES },
      { key: "principal", label: "渡す相手", required: true, maxLength: 254, description: "人はメールアドレスかユーザー ID、ほかは ID" },
    );
  fields.push({ key: "until", label: "期限（空なら無期限）", type: "date", description: "その日の終わりに外れる" });

  async function grant(v: FormValues) {
    const type = user ? "user" : String(v.type);
    const body: Record<string, unknown> = {
      role: v.role,
      principal_type: type,
      principal_id: user ?? (type === "user" ? await resolveUser(String(v.principal)) : String(v.principal).trim()),
    };
    if (v.until) body.valid_until = endOfDay(String(v.until));
    await api("POST", "/role-bindings", body);
    toast("渡しました");
    onDone();
  }
  return (
    <FormDialog
      title="権限を渡す"
      intro="渡した権限はすぐに効き、監査ログに残ります。自分が持っていない権限は渡せません。"
      fields={fields}
      saveLabel="渡す"
      onSave={grant}
      trigger={<Button variant={user ? undefined : "primary"}>渡す</Button>}
    />
  );
}

/** 権限を外す確認。target が無ければ閉じている。 */
export function RevokeDialog({ target, roles, onClose, onDone }: { target: RoleBinding | null; roles: Role[]; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  return (
    <ConfirmDialog
      isOpen={target !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title="権限を外す"
      confirmLabel="外す"
      tone="danger"
      onConfirm={async () => {
        if (!target) return;
        await api("POST", at("/role-bindings", target.id, ":delete"));
        toast("外しました");
        onDone();
      }}
    >
      {target ? `${target.principal_id} から「${roleLabel(target.role, roles)}」を外します。すぐに効きます。` : ""}
    </ConfirmDialog>
  );
}

/** 付与の範囲と条件。無ければ全体に効く。 */
export function BindingScope({ b }: { b: RoleBinding }) {
  return (
    <>
      {b.org_id ? (
        <>
          会社 <a href={hashHref("org", b.org_id)}>{b.org_id}</a>
        </>
      ) : (
        "全体"
      )}
      {b.resource_type && <Tag>{b.resource_type + (b.resource_id ? ":" + b.resource_id : "")}</Tag>}
      {b.condition && <Tag>条件つき</Tag>}
    </>
  );
}

export function BindingPeriod({ b }: { b: RoleBinding }) {
  if (!b.valid_from && !b.valid_until) return <>無期限</>;
  return <>{(b.valid_from ? formatDayTime(b.valid_from) : "") + " 〜 " + (b.valid_until ? formatDayTime(b.valid_until) : "")}</>;
}

const roleFields = (r?: Role): FormField[] => [
  { key: "name", label: "名前", required: true, wide: true, maxLength: 64, value: r?.name },
  {
    key: "permissions",
    label: "できること（1 行に 1 つ）",
    type: "textarea",
    required: true,
    value: r?.permissions.join("\n"),
    description: "例 users:read、orgs:create、audit:read。組み込みのロールの中身が見本になる",
  },
];

/** 権限の付与と、独自のロール（管理 API の /v1/admin/role-bindings と /v1/admin/roles。design.md 4.11）。 */
export function Roles() {
  const [roles, setRoles] = useState<Role[] | null>(null);
  const [bindings, setBindings] = useState<RoleBinding[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [revoking, setRevoking] = useState<RoleBinding | null>(null);
  const [editing, setEditing] = useState<Role | null>(null);
  const [deleting, setDeleting] = useState<Role | null>(null);
  const toast = useToast();
  const load = useCallback(() => {
    setError(null);
    // 表は同じ行を描き直さないので、行の中で使うロールの名前と一緒に入れる
    Promise.all([listRoles(), api<{ bindings: RoleBinding[] }>("GET", "/role-bindings")]).then(([roles, r]) => {
      setRoles(roles);
      setBindings(r.bindings);
    }, setError);
  }, []);
  useEffect(load, [load]);

  const bindingColumns: DataColumn<RoleBinding>[] = [
    {
      id: "principal",
      name: "相手",
      isRowHeader: true,
      render: (b) => (
        <>
          <Tag>{TYPES.find((t) => t.value === b.principal_type)?.label ?? b.principal_type}</Tag>{" "}
          {b.principal_type === "user" ? <a href={hashHref("user", b.principal_id)}>{b.principal_id}</a> : b.principal_id}
        </>
      ),
    },
    { id: "role", name: "ロール", render: (b) => roleLabel(b.role, roles ?? []) },
    { id: "scope", name: "範囲", render: (b) => <BindingScope b={b} /> },
    { id: "period", name: "期間", render: (b) => <BindingPeriod b={b} /> },
    {
      id: "actions",
      name: "操作",
      render: (b) => (
        <Button variant="quiet" onPress={() => setRevoking(b)}>
          外す
        </Button>
      ),
    },
  ];
  const roleColumns: DataColumn<Role>[] = [
    { id: "name", name: "名前", isRowHeader: true, render: (r) => roleLabel(r.id, roles ?? []) },
    {
      id: "permissions",
      name: "できること",
      render: (r) => (
        <details>
          <summary>{r.permissions.length + " 個"}</summary>
          <span className="iam-hash">{r.permissions.join("、")}</span>
        </details>
      ),
    },
    {
      id: "actions",
      name: "操作",
      render: (r) =>
        r.builtin ? (
          <Tag>組み込み</Tag>
        ) : (
          <span className="iam-copy">
            <Button variant="quiet" onPress={() => setEditing(r)}>
              変える
            </Button>
            <Button variant="quiet" onPress={() => setDeleting(r)}>
              消す
            </Button>
          </span>
        ),
    },
  ];
  const body = (v: FormValues) => ({ name: v.name, permissions: lines(v.permissions) });

  if (error) return <ErrorNotice error={error} onRetry={load} />;
  return (
    <>
      <Panel title="渡してある権限" action={roles && <GrantDialog roles={roles} onDone={load} />}>
        <p>この iam 全体の運営の権限です。会社の中の役割（持ち主・管理者）は、会社の側で決めます。</p>
        <DataTable label="渡してある権限" columns={bindingColumns} rows={bindings ?? []} emptyText={bindings ? "ありません。" : "読み込んでいます…"} />
        <RevokeDialog target={revoking} roles={roles ?? []} onClose={() => setRevoking(null)} onDone={load} />
      </Panel>
      <Panel
        title="ロール"
        action={
          <FormDialog
            title="ロールを作る"
            intro="できることをまとめて名前を付けます。自分が持っていない権限は入れられません。"
            fields={roleFields()}
            saveLabel="作る"
            onSave={async (v) => {
              await api("POST", "/roles", body(v));
              toast("作りました");
              load();
            }}
            trigger={<Button>作る</Button>}
          />
        }
      >
        <DataTable label="ロール" columns={roleColumns} rows={roles ?? []} emptyText="読み込んでいます…" />
        {editing && (
          <FormDialog
            title="ロールを変える"
            intro="このロールを渡してある相手の全員に、すぐに効きます。"
            fields={roleFields(editing)}
            onSave={async (v) => {
              await api("PUT", at("/roles", editing.id), body(v));
              toast("保存しました");
              load();
            }}
            isOpen
            onOpenChange={(open) => {
              if (!open) setEditing(null);
            }}
          />
        )}
        <ConfirmDialog
          isOpen={deleting !== null}
          onOpenChange={(open) => {
            if (!open) setDeleting(null);
          }}
          title="ロールを消す"
          confirmLabel="消す"
          tone="danger"
          onConfirm={async () => {
            if (!deleting) return;
            await api("POST", at("/roles", deleting.id, ":delete"));
            toast("消しました");
            load();
          }}
        >
          {`「${deleting?.name ?? ""}」を消します。渡してある相手からも外れます。元に戻せません。`}
        </ConfirmDialog>
      </Panel>
    </>
  );
}
