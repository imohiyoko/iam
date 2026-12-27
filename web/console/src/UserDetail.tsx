import { Button, DataTable, ErrorNotice, Panel, Status, Tag, at, formatDayTime, hashHref } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useEffect, useState } from "react";
import { api, type AdminSession, type Suspension, type UserDetail as Detail } from "./api";
import { UserState } from "./Users";

const VERIFIED_VIA: Record<string, string> = {
  code: "コード",
  oauth_provider: "外部のログイン",
  sso: "Org の SSO",
  invitation: "招待",
  admin: "運営者",
};

const RESTRICTIONS: Record<string, string> = {
  second_factor: "2 要素目の確認待ち",
  enroll: "登録待ち",
  recovery: "復旧中",
  deletion_pending: "削除の予定",
};

const sessionColumns: DataColumn<AdminSession>[] = [
  { id: "authenticated_at", name: "ログイン", isRowHeader: true, render: (s) => formatDayTime(s.authenticated_at) },
  { id: "last_seen_at", name: "最後の利用", render: (s) => formatDayTime(s.last_seen_at) },
  { id: "auth_methods", name: "認証手段", render: (s) => s.auth_methods.join("・") },
  { id: "restriction", name: "制限", render: (s) => (s.restriction ? <Tag>{RESTRICTIONS[s.restriction] ?? s.restriction}</Tag> : "") },
  { id: "expires_at", name: "期限", render: (s) => formatDayTime(s.expires_at) },
];

export const suspensionColumns: DataColumn<Suspension>[] = [
  { id: "starts_at", name: "始まり", isRowHeader: true, render: (s) => formatDayTime(s.starts_at) },
  {
    id: "state",
    name: "状態",
    render: (s) =>
      s.active ? (
        <Status kind="warn">{s.effect === "flag" ? "印だけ" : "停止中"}</Status>
      ) : s.lifted_at ? (
        <Tag>{"解除 " + formatDayTime(s.lifted_at)}</Tag>
      ) : (
        <Tag>終わった</Tag>
      ),
  },
  { id: "category", name: "分類", render: (s) => s.category },
  { id: "reason", name: "理由", render: (s) => s.reason + (s.external_ref ? `（${s.external_ref}）` : "") },
  { id: "ends_at", name: "終わり", render: (s) => (s.ends_at ? formatDayTime(s.ends_at) : "無期限") },
];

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

  useEffect(() => {
    setUser(null);
    setError(null);
    api<Detail>("GET", at("/users", id)).then(setUser, setError);
    api<{ sessions: AdminSession[] }>("GET", at("/users", id) + "/sessions").then((r) => setSessions(r.sessions), setSessionsError);
  }, [id]);

  async function showPii() {
    setPiiError(null);
    try {
      setUser(await api<Detail>("GET", at("/users", id) + "?include_pii=true"));
      setShowingPii(true);
    } catch (e) {
      setPiiError(e);
    }
  }

  if (error) return <ErrorNotice error={error} />;
  if (!user) return <p>読み込んでいます…</p>;
  const c = user.credentials;
  return (
    <>
      <p>
        <a href={hashHref("users")}>ユーザーの一覧へ戻る</a>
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
              <dt>管理する Org</dt>
              <dd>{user.managed_by_org_id}</dd>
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

      <Panel title="停止の履歴">
        <DataTable label="停止の履歴" columns={suspensionColumns} rows={user.suspensions} emptyText="ありません。" />
      </Panel>

      {user.memberships && (
        <Panel title="Org の所属">
          <ul className="iam-list">
            {user.memberships.length === 0 && <li>ありません。</li>}
            {user.memberships.map((m) => (
              <li key={m.id}>
                {m.org_id} <Tag>{m.role}</Tag> {m.status === "active" ? <Status kind="ok">所属中</Status> : <Tag>{m.status === "invited" ? "招待中" : "終了"}</Tag>}
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}
