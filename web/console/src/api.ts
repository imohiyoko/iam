// 管理 API の呼び出し（運営者の画面。ADR 0144、0145）。画面は BFF の /console/api/v1/admin/… を同じオリジンから呼ぶだけで、
// トークンはサーバーの側にある。ログインと権限の判定は IAM（BFF と管理 API）がする。
import { createClient, type Page } from "@imohiyoko/ui";

/** 画面の置き場所（/console/）。BFF の道はここからの相対で指す。 */
export const consoleBase = location.pathname.replace(/\/console\/.*$/, "/console");

/**
 * ログインへ送る。戻り先は今の画面。401 は、ログインしていない・ログインが切れた・直近の認証が足りない
 * （reauthentication_required。15 分）のどれでも、ログインし直せば直る（BFF が max_age を付けて求める）。
 */
function toLogin(): Promise<never> {
  location.assign(
    consoleBase + "/auth/login?return_to=" + encodeURIComponent(location.pathname + location.search + location.hash),
  );
  return new Promise<never>(() => {});
}

/**
 * 管理の操作には、この iam に登録した passkey でのログインが要る（401 passkey_required。ADR 0152）。ログインし直しても
 * 同じログインが使い回されるだけなので、ログインへは送らず（送ると回り続ける）、画面に知らせて選んでもらう。
 */
let passkeyListener: (() => void) | null = null;

export function onPasskeyRequired(f: () => void): void {
  passkeyListener = f;
}

/** passkey でログインし直す道。BFF は passkey=1 なら今のログインを使い回さない（prompt=login）。 */
export function passkeyLoginHref(): string {
  return consoleBase + "/auth/login?passkey=1&return_to=" + encodeURIComponent(location.pathname + location.search + location.hash);
}

/** iam の失敗は { error } だけのことがあるので、部品（createClient）が読む reasons に写す（API は変えない）。 */
async function iamFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const r = await fetch(input, init);
  if (r.ok) return r;
  if (r.status === 401) {
    const body = (await r
      .clone()
      .json()
      .catch(() => null)) as { error?: string } | null;
    if (body?.error !== "passkey_required") return r;
    passkeyListener?.();
    return new Response(JSON.stringify({ reasons: ["passkey_required"] }), {
      status: 403,
      headers: { "Content-Type": "application/json" },
    });
  }
  const body = (await r
    .clone()
    .json()
    .catch(() => null)) as { error?: string; reasons?: string[] } | null;
  if (!body?.error || body.reasons?.length) return r;
  return new Response(JSON.stringify({ ...body, reasons: [body.error] }), {
    status: r.status,
    headers: { "Content-Type": "application/json" },
  });
}

export const api = createClient(consoleBase + "/api/v1/admin", {
  reasons: {
    permission_denied: "この操作の権限がありません。",
    not_found: "見つかりませんでした。",
    reserved: "運営者の画面のための設定は、ここからは変えられません。",
    invalid_request: "入力を確かめてください。",
    invalid_period: "終わりは、始まりと今より後にしてください。",
    start_in_past: "始まりの日時が過ぎています。今すぐ止めるなら、始まる日を空にしてください。",
    unknown_category: "この分類は使えません。画面を読み込み直してください。",
    last_owner: "最後の realm:owner は停止できません。",
    passkey_required: "管理の操作には、この iam に登録した passkey でのログインが要ります。",
  },
  onUnauthorized: toLogin,
  fetch: iamFetch,
});

/** 画面のセッションの持ち主（BFF の /console/session）。 */
export interface ConsoleSession {
  sub: string;
  email?: string;
  auth_time: string;
}

export async function getSession(): Promise<ConsoleSession> {
  const r = await fetch(consoleBase + "/session", { headers: { Accept: "application/json" }, credentials: "same-origin" });
  if (r.status === 401) return toLogin();
  if (!r.ok) throw new Error(String(r.status));
  return (await r.json()) as ConsoleSession;
}

/** 画面のログアウト（BFF）。画面の認可だけを失効させ、ブラウザのログインは残す。 */
export async function logout(): Promise<void> {
  const r = await fetch(consoleBase + "/auth/logout", { method: "POST", credentials: "same-origin" });
  if (!r.ok) throw new Error(String(r.status));
}

/** GET /v1/admin/users の 1 件（api/admin.yaml の AdminUserSummary）。 */
export interface UserSummary {
  id: string;
  status: "active" | "deleted" | "merged";
  suspended: boolean;
  valid_from?: string;
  valid_until?: string;
  deletion_scheduled_at?: string;
  legal_hold?: boolean;
  managed_by_org_id?: string;
  created_at: string;
}

/** ユーザーの一覧は users で返すので、部品（useCursorList）の形 items に詰め替える。 */
export async function listUsers(params: string): Promise<Page<UserSummary>> {
  const r = await api<{ users: UserSummary[]; next_cursor?: string }>("GET", "/users" + params);
  return { items: r.users, next_cursor: r.next_cursor };
}

/** GET /v1/admin/users/{id}（api/admin.yaml の AdminUserDetail）。画面で使う項目だけ。 */
export interface UserDetail extends UserSummary {
  merged_into?: string;
  emails: { id: string; email?: string; primary: boolean; verified: boolean; verified_via?: string; created_at: string }[];
  credentials: {
    passkeys: { id: string; name: string; created_at: string; last_used_at?: string; authenticator_name?: string }[];
    identities: { id: string; connection: string; created_at: string }[];
    totp: { id: string; created_at: string }[];
    credentials: { id: string; method: string; created_at: string; last_used_at?: string }[];
    password?: { created_at: string };
  };
  recovery_codes_remaining?: number;
  suspensions: Suspension[];
  memberships?: { id: string; org_id: string; status: "invited" | "active" | "ended"; role: string; created_at: string }[];
}

/** 停止（api/admin.yaml の Suspension）。 */
export interface Suspension {
  id: string;
  category: string;
  reason: string;
  external_ref?: string;
  starts_at: string;
  ends_at?: string;
  active: boolean;
  created_by?: string;
  created_at: string;
  lifted_at?: string;
  lifted_by?: string;
  lift_reason?: string;
  effect?: "flag";
}

/** 停止の分類（api/admin.yaml の SuspensionCategory）。realm で足したものを含む。allowed は自分が停止・解除に使えるか。 */
export interface SuspensionCategory {
  name: string;
  builtin: boolean;
  allowed: boolean;
}

export async function listSuspensionCategories(): Promise<SuspensionCategory[]> {
  return (await api<{ categories: SuspensionCategory[] }>("GET", "/suspension-categories")).categories;
}

/** 有効なセッション（api/admin.yaml の AdminSession）。 */
export interface AdminSession {
  id: string;
  authenticated_at: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  auth_methods: string[];
  restriction?: string;
  active_org_id?: string;
}

/** 監査ログの 1 件（api/admin.yaml の AuditEvent）。 */
export interface AuditEvent {
  id: string;
  seq: number;
  hash: string;
  time: string;
  type: string;
  result: string;
  actor: { type: string; id?: string };
  org_id?: string;
  session_id?: string;
  sid?: string;
  ip?: string;
  user_agent?: string;
  request_id?: string;
  trace_id?: string;
  details?: Record<string, unknown>;
  client?: { ip?: string; user_agent?: string };
  client_unreadable?: boolean;
}

/** GET /v1/admin/audit-events。params は query() で作った ?… */
export async function listAuditEvents(params: string): Promise<Page<AuditEvent>> {
  const r = await api<{ events: AuditEvent[]; next_cursor?: string }>("GET", "/audit-events" + params);
  return { items: r.events, next_cursor: r.next_cursor };
}
