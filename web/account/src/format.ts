import { getLanguage } from "@imohiyoko/ui";
import type { AccessHistoryEntry } from "./api";
import { t } from "./i18n";

const regions = new Intl.DisplayNames([getLanguage().locale], { type: "region", fallback: "code" });

/** 国の名前（JP → 日本）。分からなければコードのまま。 */
export function countryName(code: string): string {
  try {
    return regions.of(code) ?? code;
  } catch {
    return code;
  }
}

/** 場所：「日本（JP-13）」。地域（ISO 3166-2）の名前は Intl に無いので、コードを添える。 */
export function placeText(e: AccessHistoryEntry): string {
  if (!e.country) return "";
  const country = countryName(e.country);
  return e.region ? t("{country}（{region}）", { country, region: e.region }) : country;
}

/** 回線：事業者の名前か AS 番号と、切り詰めた接続元。 */
export function networkText(e: AccessHistoryEntry): string {
  const carrier = e.asn_org || (e.asn ? `AS${e.asn}` : "");
  return [carrier, e.network].filter(Boolean).join(" ");
}

export const KIND_LABELS: Record<AccessHistoryEntry["kind"], string> = {
  login: t("ログイン"),
  service: t("サービスの利用"),
  anomaly: t("普段と違う使われ方"),
  risk: t("ほかのサービスからの知らせ"),
};
