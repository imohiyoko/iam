import { ApiError, Button, DataTable, ErrorNotice, FormDialog, Panel, Status, Tag, at, formatDayTime, hashHref, useToast } from "@imohiyoko/ui";
import type { DataColumn, FormField, FormValues } from "@imohiyoko/ui";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, listRoles, listSuspensionCategories, type AdminSession, type Role, type RoleBinding, type Suspension, type SuspensionCategory, type UserDetail as Detail } from "./api";
import { BindingPeriod, BindingScope, GrantDialog, RevokeDialog, roleLabel } from "./Roles";
import { TIMES, endOfDay, fromLocalInput } from "./time";
import { UserState } from "./Users";

const VERIFIED_VIA: Record<string, string> = {
  code: "コード",
  oauth_provider: "外部のログイン",
  sso: "会社の SSO",
  invitation: "招待",
  admin: "運営者",
};

const RESTRICTIONS: Record<string, string> = {
  second_factor: "2 要素目の確認待ち",
  enroll: "登録待ち",
  recovery: "復旧中",
  deletion_pending: "削除の予定",
};

const CATEGORIES: Record<string, string> = {
  tos_violation: "規約違反",
  customer_request: "本人や顧客からの依頼",
  security_risk: "セキュリティの危険",
  billing: "支払い",
};

const sessionColumns: DataColumn<AdminSession>[] = [
  { id: "authenticated_at", name: "ログイン", isRowHeader: true, render: (s) => formatDayTime(s.authenticated_at) },
  { id: "last_seen_at", name: "最後の利用", render: (s) => formatDayTime(s.last_seen_at) },
  { id: "auth_methods", name: "認証手段", render: (s) => s.auth_methods.join("・") },
  { id: "restriction", name: "制限", render: (s) => (s.restriction ? <Tag>{RESTRICTIONS[s.restriction] ?? s.restriction}</Tag> : "") },
  { id: "expires_at", name: "期限", render: (s) => formatDayTime(s.expires_at) },
];

/** まだ始まっていない停止（予約）か。 */
const isReserved = (s: Suspension) => !s.lifted_at && new Date(s.starts_at) > new Date();

/** 今効いている停止か。API の active は取った時点のものなので、開いたまま始まりや終わりを過ぎても合うように時刻から見る。 */
const isActive = (s: Suspension) => !s.lifted_at && !isReserved(s) && (!s.ends_at || new Date(s.ends_at) > new Date());

/** 始まる前に解除した（予約を取り消した）停止か。 */
const isCancelled = (s: Suspension) => !!s.lifted_at && new Date(s.lifted_at) < new Date(s.starts_at);

const suspensionColumns: DataColumn<Suspension>[] = [
  { id: "starts_at", name: "始まり", isRowHeader: true, render: (s) => formatDayTime(s.starts_at) },
  {
    id: "state",
    name: "状態",
    render: (s) =>
      isActive(s) ? (
        <Status kind="warn">{s.effect === "flag" ? "印だけ" : "停止中"}</Status>
      ) : s.lifted_at ? (
        <Tag>{(isCancelled(s) ? "予約の取り消し " : "解除 ") + formatDayTime(s.lifted_at)}</Tag>
      ) : isReserved(s) ? (
        <Tag>予約</Tag>
      ) : (
        <Tag>終わった</Tag>
      ),
  },
  { id: "category", name: "分類", render: (s) => CATEGORIES[s.category] ?? s.category },
  { id: "reason", name: "理由", render: (s) => s.reason + (s.external_ref ? `（${s.external_ref}）` : "") },
  { id: "ends_at", name: "終わり", render: (s) => (s.ends_at ? formatDayTime(s.ends_at) : "無期限") },
];

/** 停止の入力欄。分類は、自分が停止に使えるものだけを出す（realm で足した分類は名前のまま）。 */
const suspendFields = (categories: SuspensionCategory[]): FormField[] => [
  {
    key: "category",
    label: "分類",
    type: "select",
    required: true,
    value: categories[0]?.name,
    options: categories.map((c) => ({ value: c.name, label: CATEGORIES[c.name] ?? c.name })),
  },
  {
    key: "effect",
    label: "効き方",
    type: "select",
    required: true,
    value: "stop",
    options: [
      { value: "stop", label: "止める" },
      { value: "flag", label: "印だけ（止めずに一覧で目印にする）" },
    ],
  },
  { key: "reason", label: "理由（内部向け。監査ログに残る）", type: "textarea", required: true, maxLength: 1000 },
  { key: "starts_on", label: "始まる日（空なら今すぐ）", type: "date", description: "先の日時なら予約になる" },
  { key: "starts_time", label: "始まる時刻", type: "select", value: "00:00", options: TIMES, description: "始まる日を入れたときだけ使う" },
  { key: "ends_at", label: "終わる日（空なら無期限）", type: "date", description: "その日の終わりに解ける" },
  { key: "external_ref", label: "外部の参照（課金の番号など。同じなら二重に作らない）", maxLength: 200 },
];

const LIFT_FIELDS: FormField[] = [{ key: "reason", label: "解除の理由（監査ログに残る）", type: "textarea", required: true, maxLength: 1000 }];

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
      if (!start) throw new ApiError(400, { reasons: ["no_such_time"] }, { reasons: { no_such_time: "この始まりの日時はありません（夏時間の切り替え）。" } });
      body.starts_at = start;
      // 過ぎていれば、予約のつもりですぐに止めてしまわないように、サーバーに断ってもらう（手元の時計は当てにしない）
      body.scheduled = true;
    }
    if (v.ends_at) body.ends_at = endOfDay(String(v.ends_at));
    if (v.external_ref) body.external_ref = v.external_ref;
    if (v.effect === "flag") body.effect = "flag";
    const made = await api<Suspension>("POST", at("/users", id) + "/suspensions", body);
    // 外部の参照が同じ停止が既にあれば、API は作らずにそれを返す
    if (user?.suspensions.some((s) => s.id === made.id)) toast("同じ外部の参照の停止が既にあるので、新しく作りませんでした");
    else toast(v.starts_on ? "予約しました" : v.effect === "flag" ? "印を付けました" : "停止しました");
    load();
  }

  async function lift(v: FormValues) {
    if (!lifting) return;
    const lifted = await api<Suspension>("POST", at("/suspensions", lifting.id) + ":lift", { reason: v.reason });
    setLifting(null);
    toast(isCancelled(lifted) ? "予約を取り消しました" : "解除しました");
    load();
  }

  const columns: DataColumn<Suspension>[] = [
    ...suspensionColumns,
    {
      id: "actions",
      name: "操作",
      render: (s) =>
        (isActive(s) || isReserved(s)) && !barred(s.category) ? (
          <Button variant="quiet" onPress={() => setLifting(s)}>
            {isReserved(s) ? "取り消す" : "解除する"}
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
  if (!user) return <p>読み込んでいます…</p>;
  const c = user.credentials;
  return (
    <>
      <p className="iam-links">
        <a href={hashHref("users")}>ユーザーの一覧へ戻る</a>
        <a href={hashHref("audit", undefined, { target_id: user.id })}>このユーザーの監査ログ</a>
      </p>
      <Panel title="ユーザー">
        <dl className="iam-facts">
          <dt>ユーザー ID</dt>
          <dd>
            <code>{user.id}</code>
          </dd>
          <dt>状態</dt>
          <dd>
            <UserState u={user} />
          </dd>
          {user.merged_into && (
            <>
              <dt>統合先</dt>
              <dd>
                <a href={hashHref("user", user.merged_into)}>{user.merged_into}</a>
              </dd>
            </>
          )}
          {(user.valid_from || user.valid_until) && (
            <>
              <dt>使える期間</dt>
              <dd>
                {(user.valid_from ? formatDayTime(user.valid_from) : "") + " 〜 " + (user.valid_until ? formatDayTime(user.valid_until) : "")}
              </dd>
            </>
          )}
          {user.managed_by_org_id && (
            <>
              <dt>管理する会社</dt>
              <dd>
                <a href={hashHref("org", user.managed_by_org_id)}>{user.managed_by_org_id}</a>
              </dd>
            </>
          )}
          <dt>登録</dt>
          <dd>{formatDayTime(user.created_at)}</dd>
        </dl>
      </Panel>

      <Panel title="メールアドレス">
        <ul className="iam-list">
          {user.emails.map((e) => (
            <li key={e.id}>
              {e.email ?? <span className="iam-muted">（隠しています）</span>} {e.primary && <Tag>主</Tag>}{" "}
              {e.verified ? <Status kind="ok">{"確認済み" + (e.verified_via ? `（${VERIFIED_VIA[e.verified_via] ?? e.verified_via}）` : "")}</Status> : <Status kind="warn">未確認</Status>}
            </li>
          ))}
        </ul>
        {!showingPii && user.emails.length > 0 && (
          <>
            <p className="iam-muted">アドレスを出すと、誰がいつ見たかが監査ログに残ります。</p>
            <Button onPress={showPii}>アドレスを表示する</Button>
          </>
        )}
        {piiError ? <ErrorNotice error={piiError} /> : null}
      </Panel>

      <Panel title="認証手段">
        <ul className="iam-list">
          <li>{"パスワード：" + (c.password ? "設定済み（" + formatDayTime(c.password.created_at) + "）" : "なし")}</li>
          <li>{"passkey：" + c.passkeys.length + " 個" + (c.passkeys.length ? "（" + c.passkeys.map((p) => p.authenticator_name || p.name).join("、") + "）" : "")}</li>
          <li>{"認証アプリ（TOTP）：" + c.totp.length + " 個"}</li>
          <li>{"外部のログイン：" + (c.identities.length ? c.identities.map((i) => i.connection).join("、") : "なし")}</li>
          {c.credentials.length > 0 && <li>{"そのほか：" + c.credentials.map((x) => x.method).join("、")}</li>}
          {user.recovery_codes_remaining !== undefined && <li>{"リカバリーコードの残り：" + user.recovery_codes_remaining}</li>}
        </ul>
      </Panel>

      <Panel title="ログイン中のセッション">
        {sessionsError ? (
          <ErrorNotice error={sessionsError} />
        ) : (
          <DataTable label="ログイン中のセッション" columns={sessionColumns} rows={sessions ?? []} emptyText={sessions ? "ありません。" : "読み込んでいます…"} />
        )}
      </Panel>

      <Panel title="停止">
        {categoriesError ? <ErrorNotice error={categoriesError} onRetry={loadCategories} /> : null}
        {user.status !== "deleted" && user.status !== "merged" && usable.length > 0 && (
          <p>
            <FormDialog
              title="ユーザーを停止する"
              intro="止めると、このユーザーはログインできなくなり、今のセッションも使えなくなります（遅くとも数分のうちに）。本人には分類だけが伝わり、理由は見えません。始まる日を入れると、その時刻に始まる予約になります。"
              fields={suspendFields(usable)}
              saveLabel="停止する"
              tone="danger"
              onSave={suspend}
              trigger={<Button variant="danger">停止する</Button>}
            />
          </p>
        )}
        <DataTable label="停止の履歴" columns={columns} rows={user.suspensions} emptyText="ありません。" />
        <FormDialog
          title={lifting && isReserved(lifting) ? "停止の予約を取り消す" : "停止を解除する"}
          intro={
            lifting && isReserved(lifting)
              ? "始まる前に取り消せば、この停止は始まりません。"
              : "解除しても、停止の前からのセッションは戻りません（本人はログインし直します）。"
          }
          fields={LIFT_FIELDS}
          saveLabel={lifting && isReserved(lifting) ? "取り消す" : "解除する"}
          onSave={lift}
          isOpen={lifting !== null}
          onOpenChange={(open) => {
            if (!open) setLifting(null);
          }}
        />
      </Panel>

      <Grants id={user.id} />

      {user.memberships && (
        <Panel title="会社の所属">
          <ul className="iam-list">
            {user.memberships.length === 0 && <li>ありません。</li>}
            {user.memberships.map((m) => (
              <li key={m.id}>
                <a href={hashHref("org", m.org_id)}>{m.org_id}</a> <Tag>{m.role}</Tag> {m.status === "active" ? <Status kind="ok">所属中</Status> : <Tag>{m.status === "invited" ? "招待中" : "終了"}</Tag>}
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
    { id: "role", name: "ロール", isRowHeader: true, render: (b) => roleLabel(b.role, roles ?? []) },
    { id: "scope", name: "範囲", render: (b) => <BindingScope b={b} /> },
    { id: "period", name: "期間", render: (b) => <BindingPeriod b={b} /> },
    {
      id: "actions",
      name: "操作",
      render: (b) =>
        b.via_group_id ? (
          <Tag>{"グループ " + b.via_group_id}</Tag>
        ) : roles && !b.org_id ? (
          <Button variant="quiet" onPress={() => setRevoking(b)}>
            外す
          </Button>
        ) : (
          ""
        ),
    },
  ];
  return (
    <Panel title="権限" action={roles && <GrantDialog roles={roles} user={id} onDone={load} />}>
      {error ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : (
        <DataTable label="権限" columns={columns} rows={bindings ?? []} emptyText={bindings ? "ありません。" : "読み込んでいます…"} />
      )}
      <RevokeDialog target={revoking} roles={roles ?? []} onClose={() => setRevoking(null)} onDone={load} />
    </Panel>
  );
}
