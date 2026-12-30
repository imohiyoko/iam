// 画面の言葉。日本語をそのまま鍵にし、英語は en.ts に置く。言葉を足すときは t("…") で書き、en.ts に英語を足す
// （足りなければ型の検査で、t() を通していない言葉や使わなくなった英語は scripts/i18n.mjs で止まる）。
//
// 言語はブラウザの設定で決める。ログインの画面と同じく、日本語にも英語にも当たらなければ英語にする。
// 開いている間は変わらないので、モジュールの先頭でも t() を呼べる。
import { pickLocale, setLanguage } from "@imohiyoko/ui";
import { en } from "./en";

export type Text = keyof typeof en;

const locale = pickLocale(["ja", "en"], "en");
const isJapanese = /^ja\b/i.test(locale);

// 部品の英語は Log out なので、iam のほかの画面（Sign out）にそろえる
setLanguage(locale, isJapanese ? {} : { logout: "Sign out" });

/**
 * 今の言語の言葉。{name} は params の値に置き換える。
 * 日本語では同じで英語では違う言葉は、鍵の後ろの ::list（一覧の見出しなど）で分ける。出すときは外す。
 */
export function t(text: Text, params: Record<string, string | number | undefined> = {}): string {
  const s: string = isJapanese ? text.replace(/::\w+$/, "") : en[text];
  return s.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? ""));
}
