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

/** iam の失敗は { error } だけのことがあるので、部品（createClient）が読む reasons に写す（API は変えない）。 */
async function iamFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const r = await fetch(input, init);
  if (r.ok || r.status === 401) return r;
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
