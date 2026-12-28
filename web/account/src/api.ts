// IAM の公開 API の呼び出し。画面は API を呼ぶだけで、判定（ログイン・本人か）は IAM がする（ADR 0144）。
import { ApiError, createClient, type Page } from "@imohiyoko/ui";

/**
 * realm を /realms/{slug} で指すときの接頭辞（ADR 0083）。画面は {base}/account/ で配るので、そこから求める。
 * 既定の realm とホスト名で指す realm では空。
 */
// 末尾の /account/ だけを外す（realm の名前が account でも、途中のものは残す）
export const base = location.pathname.replace(/\/account\/?$/, "");

/** ログインの画面へ送る。戻り先は今の画面。IAM の /auth/login がホスト型のログイン画面に回す。 */
function toLogin(): Promise<never> {
  location.assign(
    base + "/auth/login?return_to=" + encodeURIComponent(location.pathname + location.search + location.hash),
  );
  return new Promise<never>(() => {});
}

/**
 * iam の失敗は { error, reasons } の形で、理由のコードが error だけに入ることがある。部品（createClient）は reasons の
 * 先頭で言葉を引くので、reasons が無ければ error を reasons に写す（API は変えない）。
 */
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

export const api = createClient(base + "/v1", {
  reasons: {
    not_found: "この操作は今は使えません。",
    older_credential_required:
      "この操作には、そのログインより前から持っていた認証手段（passkey など）でログインし直す必要があります。",
    own_session: "今使っているブラウザのログインは「自分ではない」にできません。",
    already_answered: "この知らせにはもう答えています。",
    rate_limited: "回数の上限に達しました。しばらくしてからもう一度試してください。",
    terms_not_current: "新しい版が出ています。今の版を読み直してください。",
    superseded: "同じサービスからもっと新しい知らせが届いています。新しい方に答えてください。",
  },
  onUnauthorized: toLogin,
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
