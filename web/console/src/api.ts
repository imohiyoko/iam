// 管理 API の呼び出し（運営者の画面。ADR 0144、0145）。画面は BFF の /console/api/v1/admin/… を同じオリジンから呼ぶだけで、
// トークンはサーバーの側にある。ログインと権限の判定は IAM（BFF と管理 API）がする。
import { ApiError, at, createClient, query, type Page } from "@imohiyoko/ui";
import { t } from "./i18n";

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

const REASONS: Record<string, string> = {
  permission_denied: t("この操作の権限がありません。"),
  not_found: t("見つかりませんでした。"),
  reserved: t("運営者の画面のための設定は、ここからは変えられません。"),
  invalid_request: t("入力を確かめてください。"),
  invalid_period: t("終わりは、始まりと今より後にしてください。"),
  start_in_past: t("始まりの日時が過ぎています。今すぐ止めるなら、始まる日を空にしてください。"),
  unknown_category: t("この分類は使えません。画面を読み込み直してください。"),
  last_owner: t("最後の realm:owner は、停止することも、権限を外すこともできません。"),
  invalid_client_metadata:
    t("アプリの内容を確かめてください。URL は https（手元の開発では http://localhost など）で、# を含められません。選んだ機能がこのサーバーで動いていないときも、登録できません。"),
  no_client_secret: t("このアプリは秘密の値を使いません。"),
  invalid_app_access: t("使える相手を確かめてください。無い相手は選べません。合わせて 200 までです。"),
  org_disabled: t("このサーバーでは、会社の機能（org）が動いていません。"),
  invalid_org_name: t("会社の名前を確かめてください。"),
  personal_org: t("個人用の会社には、この操作はできません。"),
  org_deleted: t("この会社は削除されています。"),
  deletion_not_scheduled: t("削除の予定はありません。"),
  invalid_email: t("メールアドレスを確かめてください。"),
  user_not_found: t("その相手は見つかりませんでした。"),
  ambiguous_email: t("確認の済んでいないメールアドレスを持つユーザーです。取り違えないように、ユーザー ID で指定してください。"),
  invalid_principal: t("渡す相手が見つからないか、この相手には渡せません。"),
  unknown_role: t("このロールは渡せません。画面を読み込み直してください。"),
  role_exists: t("同じ名前のロールがあります。"),
  binding_exists: t("同じ権限を、もう渡してあります。"),
  invalid_name: t("名前を確かめてください。realm:・org:・system: で始まる名前は使えません。"),
  invalid_permission: t("権限の形を確かめてください。users:read のように、対象と操作を : でつなぎます。"),
  unknown_permission: t("登録されていない権限が入っています。"),
  invalid_validity: t("期限は、今より後にしてください。"),
  invalid_json: t("公開鍵を JSON として読めませんでした。"),
  passkey_required: t("管理の操作には、この iam に登録した passkey でのログインが要ります。"),
};

export const api = createClient(consoleBase + "/api/v1/admin", {
  reasons: REASONS,
  onUnauthorized: toLogin,
  fetch: iamFetch,
});

/** 画面の側で見つけた入力の誤り。code は REASONS の理由。 */
export const inputError = (code: string) => new ApiError(400, { reasons: [code] }, { reasons: REASONS });

/** 画面のセッションの持ち主（BFF の /console/session）。 */
export interface ConsoleSession {
  sub: string;
  email?: string;
  auth_time: string;
  /** iam の公開の URL（OIDC の issuer）。アプリの側の設定に使う。 */
  issuer: string;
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

/** 連携先（api/admin.yaml の Client）。画面で名前を付けて扱う項目だけ。ほかの項目も、変えるときに落とさないよう持っておく。 */
export interface Client {
  client_id: string;
  name: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  token_endpoint_auth_method: string;
  id_token_signed_response_alg: string;
  jwks?: Record<string, unknown>;
  backchannel_logout_uri?: string;
  client_secret?: string;
  created_at: string;
  updated_at: string;
  [key: string]: unknown;
}

/** 組み込みの連携先（この画面そのもの）。API が変更を断る。 */
export const CONSOLE_CLIENT_ID = "iam-admin-console";

/** 連携先を使える相手（api/admin.yaml の AppAccess）。 */
export interface AppAccess {
  restricted: boolean;
  orgs: string[];
  groups: string[];
  users: string[];
}

/** 会社（api/admin.yaml の Org）。 */
export interface Org {
  id: string;
  kind: "personal" | "shared";
  name?: string;
  personal_owner_id?: string;
  parent_id?: string;
  valid_from?: string;
  valid_until?: string;
  deletion_scheduled_at?: string;
  deleted_at?: string;
  created_at: string;
}

export async function listOrgs(params: string): Promise<Page<Org>> {
  const r = await api<{ orgs: Org[]; next_cursor?: string }>("GET", "/orgs" + params);
  return { items: r.orgs, next_cursor: r.next_cursor };
}

/** 会社の所属（api/admin.yaml の Membership）。 */
export interface Membership {
  id: string;
  user_id: string;
  status: "invited" | "active" | "ended";
  role: string;
  valid_until?: string;
  created_at: string;
}

export async function listMemberships(orgId: string, params: string): Promise<Page<Membership>> {
  const r = await api<{ memberships: Membership[]; next_cursor?: string }>("GET", at("/orgs", orgId, "/memberships") + params);
  return { items: r.memberships, next_cursor: r.next_cursor };
}

/** ロール（api/admin.yaml の Role）。組み込みは id が名前。 */
export interface Role {
  id: string;
  name: string;
  permissions: string[];
  builtin: boolean;
  assignable: boolean;
}

export async function listRoles(): Promise<Role[]> {
  return (await api<{ roles: Role[] }>("GET", "/roles")).roles;
}

/** ロールの付与（api/admin.yaml の RoleBinding・EffectiveRoleBinding）。 */
export interface RoleBinding {
  id: string;
  role: string;
  principal_type: string;
  principal_id: string;
  org_id?: string;
  via_group_id?: string;
  resource_type?: string;
  resource_id?: string;
  condition?: Record<string, unknown>;
  valid_from?: string;
  valid_until?: string;
  created_at: string;
}

/**
 * メールアドレスかユーザー ID を、ユーザー ID にする。メールアドレスは確認の前のものでも引けるので、確認の済んでいない
 * アドレスを持つユーザーは断る（ほかの人のアドレスを入れただけのユーザーに、権限を渡さないため）。
 */
export async function resolveUser(v: string): Promise<string> {
  const s = v.trim();
  if (!s.includes("@")) return s;
  const found = (await listUsers(query({ email: s, limit: 1 }))).items[0];
  if (!found) throw inputError("user_not_found");
  const { emails } = await api<UserDetail>("GET", at("/users", found.id));
  if (emails.some((e) => !e.verified)) throw inputError("ambiguous_email");
  return found.id;
}

/** 1 行に 1 つの入力を配列にする。 */
export const lines = (v: unknown): string[] =>
  String(v ?? "")
    .split(/\s*\n\s*/)
    .map((x) => x.trim())
    .filter(Boolean);
