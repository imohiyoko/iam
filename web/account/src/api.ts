// IAM の公開 API の呼び出し。画面は API を呼ぶだけで、判定（ログイン・本人か）は IAM がする（ADR 0144）。
import { createClient, type Page } from "@imohiyoko/ui";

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

export const api = createClient(base + "/v1", {
  reasons: {
    not_found: "この画面は今は使えません。",
  },
  onUnauthorized: toLogin,
});

export interface Me {
  id: string;
  primary_email?: { email: string };
}

/** GET /v1/me/access-history の 1 行（api/public.yaml の AccessHistoryEntry）。 */
export interface AccessHistoryEntry {
  id: string;
  kind: "login" | "service" | "anomaly";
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
}

/** 履歴の API は entries で返すので、部品（useCursorList）の形 items に詰め替える。 */
export async function listAccessHistory(params: string): Promise<Page<AccessHistoryEntry>> {
  const r = await api<{ entries: AccessHistoryEntry[]; next_cursor?: string }>("GET", "/me/access-history" + params);
  return { items: r.entries, next_cursor: r.next_cursor };
}
