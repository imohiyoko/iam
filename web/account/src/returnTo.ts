import { base } from "./api";

const KEY = "iam_return_to";

/** ログインの画面が同じタブに預けた戻り先（server/app/web/login.js）。同じオリジンのパスだけを受ける。 */
function saved(): string {
  let to: string;
  try {
    to = sessionStorage.getItem(KEY) ?? "";
  } catch {
    return "";
  }
  if (!to.startsWith("/") || /[\u0000-\u001f\u007f\\]/.test(to)) return "";
  try {
    // パスだけで移ると "//" で始まる形が外の URL になりうるので、解決した絶対 URL で確かめて返す
    const u = new URL(to, location.origin);
    return u.origin === location.origin ? u.href : "";
  } catch {
    return "";
  }
}

/** ログインを終えたので、元の画面へ戻る。戻り先が無ければ本人の画面へ。 */
export function finishLogin() {
  const to = saved();
  try {
    sessionStorage.removeItem(KEY);
  } catch {
    // 使えなければ預けてもいない
  }
  if (to) location.assign(to);
  else location.assign(base + "/account/");
}

/** ログインの画面の URL。預けた戻り先があれば引き継ぐ。 */
export function loginHref(): string {
  const to = saved();
  if (!to) return base + "/login";
  const u = new URL(to);
  return base + "/login?return_to=" + encodeURIComponent(u.pathname + u.search + u.hash);
}
