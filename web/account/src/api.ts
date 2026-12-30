// IAM の公開 API の呼び出し。画面は API を呼ぶだけで、判定（ログイン・本人か）は IAM がする（ADR 0144）。
import { ApiError, createClient, query, type Page } from "@imohiyoko/ui";
import { t } from "./i18n";

/**
 * realm を /realms/{slug} で指すときの接頭辞（ADR 0083）。画面は {base}/account/ で配るので、そこから求める。
 * 既定の realm とホスト名で指す realm では空。
 */
// 末尾の /account/ だけを外す（realm の名前が account でも、途中のものは残す）
export const base = location.pathname.replace(/\/account\/?$/, "");

/**
 * ログインの画面へ送る。戻り先は今の画面。IAM の /auth/login がホスト型のログイン画面に回す。
 * ログイン中の人にもう一度求めるときは、reason（API のコード）を渡し、ログインの画面で理由を伝える。
 */
function toLogin(reason?: string): Promise<never> {
  location.assign(
    base + "/auth/login" + query({ return_to: location.pathname + location.search + location.hash, reason }),
  );
  return new Promise<never>(() => {});
}

/** コードの照合に失敗したときも 401 を返す API。ログイン切れと見分ける。 */
const VERIFY_PATHS = ["/v1/me/emails:verify", "/v1/me/totp:confirm", "/v1/me/passkeys:finish"];

const RECOVERY_PATHS = ["/v1/recovery/email:verify", "/v1/recovery/code:redeem"];

const failure = (status: number, code: string) =>
  new Response(JSON.stringify({ reasons: [code] }), { status, headers: { "Content-Type": "application/json" } });

/** 401 を見分ける：もう一度のログイン（理由つき）、コードの違い、ログイン切れ（そのまま返す）。 */
async function unauthorized(input: RequestInfo | URL, r: Response): Promise<Response> {
  const body = (await r
    .clone()
    .json()
    .catch(() => null)) as { error?: string } | null;
  if (body?.error === "reauthentication_required" || body?.error === "passkey_required") return toLogin(body.error);
  // 復旧の本人確認（ログインの前）
  if (RECOVERY_PATHS.some((p) => input === base + p)) return failure(400, "verification_failed");
  if (VERIFY_PATHS.some((p) => input === base + p)) {
    // 登録だけ・復旧専用のセッションでも読めるもので確かめる
    const methods = await fetch(base + "/v1/me/methods");
    if (methods.ok) return failure(400, "verification_failed");
  }
  return r;
}

/**
 * iam の失敗は { error, reasons } の形で、理由のコードが error だけに入ることがある。部品（createClient）は reasons の
 * 先頭で言葉を引くので、reasons が無ければ error を reasons に写す（API は変えない）。
 */
async function iamFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const r = await fetch(input, init);
  if (r.ok) return r;
  if (r.status === 401) return unauthorized(input, r);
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

const reasons: Record<string, string> = {
  not_found: t("この操作は今は使えません。"),
  older_credential_required:
    t("この操作には、そのログインより前から持っていた認証手段（passkey など）でログインし直す必要があります。"),
  own_session: t("今使っているブラウザのログインは「自分ではない」にできません。"),
  already_answered: t("この知らせにはもう答えています。"),
  rate_limited: t("回数の上限に達しました。しばらくしてからもう一度試してください。"),
  terms_not_current: t("新しい版が出ています。今の版を読み直してください。"),
  superseded: t("同じサービスからもっと新しい知らせが届いています。新しい方に答えてください。"),
  verification_failed: t("確かめられませんでした。コードが違うか、期限が切れています。"),
  invalid_email: t("正しいメールアドレスを入力してください。"),
  email_exists: t("このメールアドレスは使えません。すでに登録されています。"),
  verification_method_disabled: t("メールアドレスの追加は、今は使えません。"),
  primary_email: t("主なメールアドレスは消せません。先に別のアドレスを主にしてください。"),
  last_email: t("最後の確認済みのメールアドレスは消せません。"),
  email_unverified: t("確認の済んでいないメールアドレスは主にできません。"),
  email_bound_to_membership: t("このメールアドレスは所属している会社で使っているので、消せません。"),
  last_method: t("最後のログインの手段なので外せません。先に別の手段を足してください。"),
  passkey_exists: t("この passkey はもう登録されています。"),
  passkey_revoked: t("この passkey は前に無効にしたので、もう一度は登録できません。新しく作り直してください。"),
  passkey_not_allowed: t("この種類の passkey は、ここでは使えません。"),
  passkey_failed: t("passkey を作れませんでした。取りやめたか、この端末ではもう登録済みです。"),
  passkey_get_failed: t("passkey で確認できませんでした。もう一度試してください。"),
  bot_check_required: t("今はこの操作を受け付けられません。しばらくしてからもう一度試してください。"),
  new_method_required: t("先に、新しいログインの手段を登録してください。"),
  invalid_name: t("名前は 1〜64 文字で入力してください。"),
  totp_exists: t("認証アプリはもう登録されています。替えるときは、先に今のものを外してください。"),
  password_too_short: t("パスワードが短すぎます。"),
  password_too_long: t("パスワードが長すぎます。128 文字までにしてください。"),
  password_breached: t("このパスワードは、ほかのサービスから漏れたものの一覧にあります。別のものにしてください。"),
  password_mismatch: t("新しいパスワードが 2 つの欄で違います。"),
  current_password_mismatch: t("今のパスワードが違います。"),
  password_changed: t("別のところでパスワードが変わりました。画面を読み込み直してください。"),
};

/** 画面の中で分かった失敗を、API の失敗と同じ形にする（部品が理由を出せるように）。 */
export function fail(code: string): never {
  throw new ApiError(400, { reasons: [code] }, { reasons });
}

export const api = createClient(base + "/v1", {
  reasons,
  onUnauthorized: () => toLogin(),
  fetch: iamFetch,
});

export interface Me {
  id: string;
  primary_email?: { email: string };
  /** データの書き出しを使えるか（ADR 0160）。 */
  data_export?: boolean;
}

/** GET /v1/me/access-history の 1 行（api/public.yaml の AccessHistoryEntry）。 */
export interface AccessHistoryEntry {
  id: string;
  kind: "login" | "service" | "anomaly" | "risk";
  occurred_at: string;
  sid?: string;
  session_id?: string;
  device_id?: string;
  client_id?: string;
  client_name?: string;
  proxy: boolean;
  unusual: boolean;
  network?: string;
  browser?: string;
  country?: string;
  region?: string;
  asn?: number;
  asn_org?: string;
  location_inherited?: boolean;
  /** 兆候の種類（anomaly）や、ほかのサービスが送ってきた理由（risk）。 */
  signal?: string;
  /** ほかのサービスから受けた兆候（kind が risk。ADR 0150）。 */
  risk_type?: string;
  risk_level?: "LOW" | "MEDIUM" | "HIGH";
  source?: string;
  /** 本人の答えの行なら、その答えと答えた兆候の行の id。 */
  answer?: "confirmed" | "denied";
  answer_for?: string;
}

/** 履歴の API は entries で返すので、部品（useCursorList）の形 items に詰め替える。 */
export async function listAccessHistory(params: string): Promise<Page<AccessHistoryEntry>> {
  const r = await api<{ entries: AccessHistoryEntry[]; next_cursor?: string }>("GET", "/me/access-history" + params);
  return { items: r.entries, next_cursor: r.next_cursor };
}

/** GET /v1/me/sessions の 1 件（api/public.yaml の Session）。 */
export interface MySession {
  id: string;
  current: boolean;
  sid?: string;
}

/** 規約の今の版（api/public.yaml の TermsDocument）。accepted_at が無ければ、まだ同意していない。 */
export interface TermsDocument {
  id: string;
  document: string;
  version: string;
  title: string;
  url: string;
  effective_at: string;
  accepted_at?: string;
}

/** 同意した版（api/public.yaml の TermsAcceptance）。 */
export interface TermsAcceptance {
  id: string;
  document: string;
  version: string;
  title: string;
  url: string;
  accepted_at: string;
}

/** GET /v1/me/terms。 */
export interface TermsStatus {
  documents: TermsDocument[];
  acceptances: TermsAcceptance[];
}

/** POST /v1/me/data-export の応答（api/public.yaml の DataExport）。画面はそのまま保存するので、中身は見ない。 */
export interface DataExport {
  format: string;
  generated_at: string;
  user_id: string;
  sections: Record<string, unknown>;
}

/** GET /v1/me/methods（api/public.yaml）。 */
export interface Methods {
  available: {
    email: boolean;
    passkey: boolean;
    totp: boolean;
    password: boolean;
    password_min_length?: number;
    recovery_codes: boolean;
  };
  emails: MyEmail[];
  identities: { id: string; connection: string; created_at: string }[];
  passkeys: MyPasskey[];
  totp: { id: string; created_at: string }[];
  credentials: { id: string; method: string; created_at: string; last_used_at?: string }[];
  password?: { created_at: string };
  recovery_codes_remaining: number;
}

export interface MyEmail {
  id: string;
  /** 最小化モードでは空。 */
  email: string;
  primary: boolean;
  verified: boolean;
  created_at: string;
}

export interface MyPasskey {
  id: string;
  name: string;
  created_at: string;
  last_used_at?: string;
  /** 同期される passkey か。 */
  backup_eligible: boolean;
}

/** フィーチャーが動いていない（404）かを返す。 */
export function isOff(e: unknown): boolean {
  return e instanceof ApiError && e.status === 404;
}

/** 締め出した端末（api/public.yaml の DeviceBlock）。 */
export interface DeviceBlock {
  id: string;
  device_id?: string;
  created_at: string;
  expires_at: string;
}
