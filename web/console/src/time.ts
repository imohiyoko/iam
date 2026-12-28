// 日時の入力欄（datetime-local。手元の時刻、分まで）と、API の RFC 3339 の行き来。

const pad = (n: number) => String(n).padStart(2, "0");

/**
 * 手元の時刻の YYYY-MM-DDTHH:mm を RFC 3339（UTC）にする。読めないか、夏時間の始まりで飛ばされて存在しない時刻なら null
 * （Date は黙って別の時刻に直すので、戻して確かめる）。
 */
export function fromLocalInput(v: string): string | null {
  const d = new Date(v);
  return !Number.isNaN(d.getTime()) && toLocalInput(d.toISOString()) === v ? d.toISOString() : null;
}

/** RFC 3339 を、入力欄に入れる手元の時刻の YYYY-MM-DDTHH:mm にする。読めなければ空。 */
export function toLocalInput(v: string | undefined): string {
  const d = new Date(v ?? "");
  if (Number.isNaN(d.getTime())) return "";
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** 日付（YYYY-MM-DD）を、その日の終わり（手元の時刻）の RFC 3339 にする。 */
export function endOfDay(date: string): string {
  const [y, m, d] = date.split("-").map(Number);
  return new Date(y, m - 1, d + 1).toISOString();
}

/** 1 日の時刻の選択肢（30 分ごと）。 */
export const TIMES = Array.from({ length: 48 }, (_, i) => {
  const v = `${pad(Math.floor(i / 2))}:${i % 2 ? "30" : "00"}`;
  return { value: v, label: v };
});
