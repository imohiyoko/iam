import { ApiError, Button, DataTable, ErrorNotice, FormDialog, Panel, Status, Tag, at, formatDayTime, hashHref, useToast } from "@imohiyoko/ui";
import type { DataColumn, FormField, FormValues } from "@imohiyoko/ui";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, listRoles, listSuspensionCategories, type AdminSession, type Role, type RoleBinding, type Suspension, type SuspensionCategory, type UserDetail as Detail } from "./api";
import { t } from "./i18n";
import { BindingPeriod, BindingScope, GrantDialog, RevokeDialog, roleLabel } from "./Roles";
import { TIMES, endOfDay, fromLocalInput } from "./time";
import { UserState } from "./Users";

const VERIFIED_VIA: Record<string, string> = {
  code: t("コード"),
  oauth_provider: t("外部のログイン"),
  sso: t("会社の SSO"),
  invitation: t("招待"),
  admin: t("運営者"),
};

const RESTRICTIONS: Record<string, string> = {
  second_factor: t("2 要素目の確認待ち"),
  enroll: t("登録待ち"),
  recovery: t("復旧中"),
  deletion_pending: t("削除の予定"),
};

const CATEGORIES: Record<string, string> = {
  tos_violation: t("規約違反"),
  customer_request: t("本人や顧客からの依頼"),
  security_risk: t("セキュリティの危険"),
  billing: t("支払い"),
};

const sessionColumns: DataColumn<AdminSession>[] = [
  { id: "authenticated_at", name: t("ログイン"), isRowHeader: true, render: (s) => formatDayTime(s.authenticated_at) },
  { id: "last_seen_at", name: t("最後の利用"), render: (s) => formatDayTime(s.last_seen_at) },
  { id: "auth_methods", name: t("認証手段"), render: (s) => s.auth_methods.join(t("・")) },
  { id: "restriction", name: t("制限"), render: (s) => (s.restriction ? <Tag>{RESTRICTIONS[s.restriction] ?? s.restriction}</Tag> : "") },
  { id: "expires_at", name: t("期限"), render: (s) => formatDayTime(s.expires_at) },
];

/** まだ始まっていない停止（予約）か。 */
const isReserved = (s: Suspension) => !s.lifted_at && new Date(s.starts_at) > new Date();

/** 今効いている停止か。API の active は取った時点のものなので、開いたまま始まりや終わりを過ぎても合うように時刻から見る。 */
const isActive = (s: Suspension) => !s.lifted_at && !isReserved(s) && (!s.ends_at || new Date(s.ends_at) > new Date());

/** 始まる前に解除した（予約を取り消した）停止か。 */
const isCancelled = (s: Suspension) => !!s.lifted_at && new Date(s.lifted_at) < new Date(s.starts_at);

const suspensionColumns: DataColumn<Suspension>[] = [
  { id: "starts_at", name: t("始まり"), isRowHeader: true, render: (s) => formatDayTime(s.starts_at) },
  {
    id: "state",
    name: t("状態"),
    render: (s) =>
      isActive(s) ? (
        <Status kind="warn">{s.effect === "flag" ? t("印だけ") : t("停止中")}</Status>
      ) : s.lifted_at ? (
        <Tag>{t(isCancelled(s) ? "予約の取り消し {date}" : "解除 {date}", { date: formatDayTime(s.lifted_at) })}</Tag>
      ) : isReserved(s) ? (
        <Tag>{t("予約")}</Tag>
      ) : (
        <Tag>{t("終わった")}</Tag>
      ),
  },
  { id: "category", name: t("分類"), render: (s) => CATEGORIES[s.category] ?? s.category },
  { id: "reason", name: t("理由"), render: (s) => s.reason + (s.external_ref ? t("（{external_ref}）", { external_ref: s.external_ref }) : "") },
  { id: "ends_at", name: t("終わり"), render: (s) => (s.ends_at ? formatDayTime(s.ends_at) : t("無期限")) },
];

/** 停止の入力欄。分類は、自分が停止に使えるものだけを出す（realm で足した分類は名前のまま）。 */
const suspendFields = (categories: SuspensionCategory[]): FormField[] => [
  {
    key: "category",
    label: t("分類"),
    type: "select",
    required: true,
    value: categories[0]?.name,
    options: categories.map((c) => ({ value: c.name, label: CATEGORIES[c.name] ?? c.name })),
  },
  {
    key: "effect",
    label: t("効き方"),
    type: "select",
    required: true,
    value: "stop",
    options: [
      { value: "stop", label: t("止める") },
      { value: "flag", label: t("印だけ（止めずに一覧で目印にする）") },
    ],
  },
  { key: "reason", label: t("理由（内部向け。監査ログに残る）"), type: "textarea", required: true, maxLength: 1000 },
  { key: "starts_on", label: t("始まる日（空なら今すぐ）"), type: "date", description: t("先の日時なら予約になる") },
  { key: "starts_time", label: t("始まる時刻"), type: "select", value: "00:00", options: TIMES, description: t("始まる日を入れたときだけ使う") },
  { key: "ends_at", label: t("終わる日（空なら無期限）"), type: "date", description: t("その日の終わりに解ける") },
  { key: "external_ref", label: t("外部の参照（課金の番号など。同じなら二重に作らない）"), maxLength: 200 },
];

const LIFT_FIELDS: FormField[] = [{ key: "reason", label: t("解除の理由（監査ログに残る）"), type: "textarea", required: true, maxLength: 1000 }];

/**
 * ユーザーの詳細（管理 API の GET /v1/admin/users/{id}。ADR 0097）。メールアドレスは押したときだけ復号して出す
 * （権限 pii:read。復号は監査ログに残る）。
 */
export function UserDetail({ id }: { id: string }) {
  const [user, setUser] = useState<Detail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [sessions, setSessions] = useState<AdminSession[] | null>(null);
  const [sessionsError, setSessionsError] = useState<unknown>(null);
  const [piiError, setPiiError] = useState<unknown>(null);
  const [showingPii, setShowingPii] = useState(false);

  const [categories, setCategories] = useState<SuspensionCategory[]>([]);
  const [categoriesError, setCategoriesError] = useState<unknown>(null);
  const [lifting, setLifting] = useState<Suspension | null>(null);
  const toast = useToast();
  const piiShown = useRef(false);

  const load = useCallback(() => {
    setError(null);
    setSessionsError(null);
    // 一度アドレスを出したら、操作の後に取り直すときも出したままにする（押した時点で復号は監査ログに残っている）。
    api<Detail>("GET", at("/users", id) + (piiShown.current ? "?include_pii=true" : "")).then(setUser, setError);
    api<{ sessions: AdminSession[] }>("GET", at("/users", id) + "/sessions").then((r) => setSessions(r.sessions), setSessionsError);
  }, [id]);

  useEffect(() => {
    setUser(null);
    setShowingPii(false);
    piiShown.current = false;
    load();
  }, [load]);

  const loadCategories = useCallback(() => {
    setCategoriesError(null);
    listSuspensionCategories().then(setCategories, (e: unknown) => {
      // 停止を見る権限が無い人には、停止のボタンを出さないだけにする
      if (e instanceof ApiError && e.status === 403) return;
      // 一覧が取れなくても急ぎの停止はできるように、組み込みの分類を出す（権限は API が判定する）
      setCategories(Object.keys(CATEGORIES).map((name) => ({ name, builtin: true, allowed: true })));
      setCategoriesError(e);
    });
  }, []);
  useEffect(loadCategories, [loadCategories]);
  const usable = categories.filter((c) => c.allowed);
  // 設定から外した分類の停止も残るので、一覧に無い分類は止めずに API の判定に任せる
  const barred = (name: string) => categories.some((c) => c.name === name && !c.allowed);

  async function suspend(v: FormValues) {
    const body: Record<string, unknown> = { category: v.category, reason: v.reason };
    if (v.starts_on) {
      const start = fromLocalInput(`${v.starts_on}T${v.starts_time || "00:00"}`);
      if (!start) throw new ApiError(400, { reasons: ["no_such_time"] }, { reasons: { no_such_time: t("この始まりの日時はありません（夏時間の切り替え）。") } });
      body.starts_at = start;
      // 過ぎていれば、予約のつもりですぐに止めてしまわないように、サーバーに断ってもらう（手元の時計は当てにしない）
      body.scheduled = true;
    }
    if (v.ends_at) body.ends_at = endOfDay(String(v.ends_at));
    if (v.external_ref) body.external_ref = v.external_ref;
    if (v.effect === "flag") body.effect = "flag";
    const made = await api<Suspension>("POST", at("/users", id) + "/suspensions", body);
    // 外部の参照が同じ停止が既にあれば、API は作らずにそれを返す
    if (user?.suspensions.some((s) => s.id === made.id)) toast(t("同じ外部の参照の停止が既にあるので、新しく作りませんでした"));
    else toast(v.starts_on ? t("予約しました") : v.effect === "flag" ? t("印を付けました") : t("停止しました"));
    load();
  }

  async function lift(v: FormValues) {
    if (!lifting) return;
    const lifted = await api<Suspension>("POST", at("/suspensions", lifting.id) + ":lift", { reason: v.reason });
    setLifting(null);
    toast(isCancelled(lifted) ? t("予約を取り消しました") : t("解除しました"));
    load();
  }

  const columns: DataColumn<Suspension>[] = [
    ...suspensionColumns,
    {
      id: "actions",
      name: t("操作"),
      render: (s) =>
        (isActive(s) || isReserved(s)) && !barred(s.category) ? (
          <Button variant="quiet" onPress={() => setLifting(s)}>
            {isReserved(s) ? t("取り消す") : t("解除する")}
          </Button>
        ) : (
          ""
        ),
    },
  ];

  async function showPii() {
    setPiiError(null);
    try {
      setUser(await api<Detail>("GET", at("/users", id) + "?include_pii=true"));
      setShowingPii(true);
      piiShown.current = true;
    } catch (e) {
      setPiiError(e);
    }
  }

  if (error) return <ErrorNotice error={error} />;
  if (!user) return <p>{t("読み込んでいます…")}</p>;
  const c = user.credentials;
  return (
    <>
      <p className="iam-links">
        <a href={hashHref("users")}>{t("ユーザーの一覧へ戻る")}</a>
        <a href={hashHref("audit", undefined, { target_id: user.id })}>{t("このユーザーの監査ログ")}</a>
      </p>
      <Panel title={t("ユーザー")}>
        <dl className="iam-facts">
          <dt>{t("ユーザー ID")}</dt>
          <dd>
            <code>{user.id}</code>
          </dd>
          <dt>{t("状態")}</dt>
          <dd>
            <UserState u={user} />
          </dd>
          {user.merged_into && (
            <>
              <dt>{t("統合先")}</dt>
              <dd>
                <a href={hashHref("user", user.merged_into)}>{user.merged_into}</a>
              </dd>
            </>
          )}
          {(user.valid_from || user.valid_until) && (
            <>
              <dt>{t("使える期間")}</dt>
              <dd>
                {t("{from} 〜 {until}", { from: user.valid_from ? formatDayTime(user.valid_from) : "", until: user.valid_until ? formatDayTime(user.valid_until) : "" })}
              </dd>
            </>
          )}
          {user.managed_by_org_id && (
            <>
              <dt>{t("管理する会社")}</dt>
              <dd>
                <a href={hashHref("org", user.managed_by_org_id)}>{user.managed_by_org_id}</a>
              </dd>
            </>
          )}
          <dt>{t("登録")}</dt>
          <dd>{formatDayTime(user.created_at)}</dd>
        </dl>
      </Panel>

      <Panel title={t("メールアドレス")}>
        <ul className="iam-list">
          {user.emails.map((e) => (
            <li key={e.id}>
              {e.email ?? <span className="iam-muted">{t("（隠しています）")}</span>} {e.primary && <Tag>{t("主")}</Tag>}{" "}
              {e.verified ? <Status kind="ok">{t("確認済み{via}", { via: e.verified_via ? t("（{note}）", { note: VERIFIED_VIA[e.verified_via] ?? e.verified_via }) : "" })}</Status> : <Status kind="warn">{t("未確認")}</Status>}
            </li>
          ))}
        </ul>
        {!showingPii && user.emails.length > 0 && (
          <>
            <p className="iam-muted">{t("アドレスを出すと、誰がいつ見たかが監査ログに残ります。")}</p>
            <Button onPress={showPii}>{t("アドレスを表示する")}</Button>
          </>
        )}
        {piiError ? <ErrorNotice error={piiError} /> : null}
      </Panel>

      <Panel title={t("認証手段")}>
        <ul className="iam-list">
          <li>{t("パスワード：{state}", { state: c.password ? t("設定済み（{created_at}）", { created_at: formatDayTime(c.password.created_at) }) : t("なし") })}</li>
          <li>{t("passkey：{count} 個{names}", { count: c.passkeys.length, names: c.passkeys.length ? t("（{note}）", { note: c.passkeys.map((p) => p.authenticator_name || p.name).join(t("、")) }) : "" })}</li>
          <li>{t("認証アプリ（TOTP）：{count} 個", { count: c.totp.length })}</li>
          <li>{t("外部のログイン：{names}", { names: c.identities.length ? c.identities.map((i) => i.connection).join(t("、")) : t("なし") })}</li>
          {c.credentials.length > 0 && <li>{t("そのほか：{names}", { names: c.credentials.map((x) => x.method).join(t("、")) })}</li>}
          {user.recovery_codes_remaining !== undefined && <li>{t("リカバリーコードの残り：{recovery_codes_remaining}", { recovery_codes_remaining: user.recovery_codes_remaining })}</li>}
        </ul>
      </Panel>

      <Panel title={t("ログイン中のセッション")}>
        {sessionsError ? (
          <ErrorNotice error={sessionsError} />
        ) : (
          <DataTable label={t("ログイン中のセッション")} columns={sessionColumns} rows={sessions ?? []} emptyText={sessions ? t("ありません。") : t("読み込んでいます…")} />
        )}
      </Panel>

      <Panel title={t("停止")}>
        {categoriesError ? <ErrorNotice error={categoriesError} onRetry={loadCategories} /> : null}
        {user.status !== "deleted" && user.status !== "merged" && usable.length > 0 && (
          <p>
            <FormDialog
              title={t("ユーザーを停止する")}
              intro={t("止めると、このユーザーはログインできなくなり、今のセッションも使えなくなります（遅くとも数分のうちに）。本人には分類だけが伝わり、理由は見えません。始まる日を入れると、その時刻に始まる予約になります。")}
              fields={suspendFields(usable)}
              saveLabel={t("停止する")}
              tone="danger"
              onSave={suspend}
              trigger={<Button variant="danger">{t("停止する")}</Button>}
            />
          </p>
        )}
        <DataTable label={t("停止の履歴")} columns={columns} rows={user.suspensions} emptyText={t("ありません。")} />
        <FormDialog
          title={lifting && isReserved(lifting) ? t("停止の予約を取り消す") : t("停止を解除する")}
          intro={
            lifting && isReserved(lifting)
              ? t("始まる前に取り消せば、この停止は始まりません。")
              : t("解除しても、停止の前からのセッションは戻りません（本人はログインし直します）。")
          }
          fields={LIFT_FIELDS}
          saveLabel={lifting && isReserved(lifting) ? t("取り消す") : t("解除する")}
          onSave={lift}
          isOpen={lifting !== null}
          onOpenChange={(open) => {
            if (!open) setLifting(null);
          }}
        />
      </Panel>

      <Grants id={user.id} />

      {user.memberships && (
        <Panel title={t("会社の所属")}>
          <ul className="iam-list">
            {user.memberships.length === 0 && <li>{t("ありません。")}</li>}
            {user.memberships.map((m) => (
              <li key={m.id}>
                <a href={hashHref("org", m.org_id)}>{m.org_id}</a> <Tag>{m.role}</Tag> {m.status === "active" ? <Status kind="ok">{t("所属中")}</Status> : <Tag>{m.status === "invited" ? t("招待中") : t("終了")}</Tag>}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

/**
 * ユーザーに効く権限（管理 API の GET /v1/admin/users/{id}/role-bindings。ADR 0097）。渡す・外すのは roles:manage を持つ人だけなので、
 * ロールの一覧を読めなければ、見るだけにする。会社の範囲の付与とグループを通した付与は、ここでは外せない。
 */
function Grants({ id }: { id: string }) {
  const [bindings, setBindings] = useState<RoleBinding[] | null>(null);
  const [roles, setRoles] = useState<Role[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [revoking, setRevoking] = useState<RoleBinding | null>(null);
  const load = useCallback(() => {
    setError(null);
    // 表は同じ行を描き直さないので、行の中で使うロールの名前と一緒に入れる
    Promise.all([listRoles().catch(() => null), api<{ bindings: RoleBinding[] }>("GET", at("/users", id, "/role-bindings"))]).then(
      ([roles, r]) => {
        setRoles(roles);
        setBindings(r.bindings);
      },
      setError,
    );
  }, [id]);
  useEffect(load, [load]);
  const columns: DataColumn<RoleBinding>[] = [
    { id: "role", name: t("ロール"), isRowHeader: true, render: (b) => roleLabel(b.role, roles ?? []) },
    { id: "scope", name: t("範囲"), render: (b) => <BindingScope b={b} /> },
    { id: "period", name: t("期間"), render: (b) => <BindingPeriod b={b} /> },
    {
      id: "actions",
      name: t("操作"),
      render: (b) =>
        b.via_group_id ? (
          <Tag>{t("グループ {via_group_id}", { via_group_id: b.via_group_id })}</Tag>
        ) : roles && !b.org_id ? (
          <Button variant="quiet" onPress={() => setRevoking(b)}>
            {t("外す")}
          </Button>
        ) : (
          ""
        ),
    },
  ];
  return (
    <Panel title={t("権限")} action={roles && <GrantDialog roles={roles} user={id} onDone={load} />}>
      {error ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : (
        <DataTable label={t("権限")} columns={columns} rows={bindings ?? []} emptyText={bindings ? t("ありません。") : t("読み込んでいます…")} />
      )}
      <RevokeDialog target={revoking} roles={roles ?? []} onClose={() => setRevoking(null)} onDone={load} />
    </Panel>
  );
}
