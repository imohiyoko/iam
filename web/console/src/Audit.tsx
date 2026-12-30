import { Button, DataTable, ErrorNotice, Panel, Select, Status, Tag, TextField, at, formatDayTime, hashHref, query, useCursorList } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, listAuditEvents, type AuditEvent } from "./api";
import { t } from "./i18n";
import { fromLocalInput, toLocalInput } from "./time";

/**
 * 絞り込みの項目。URL の ?… にそのまま載せる（詳細の画面から「このユーザーの監査ログ」で開けるように）。
 * since 以上 until 未満。URL には UTC で載せるので、時差の違う人が開いても同じ範囲になる。
 */
const FILTER_KEYS = ["type_prefix", "target_id", "actor_id", "sid", "result", "since", "until"] as const;
type Filter = Partial<Record<(typeof FILTER_KEYS)[number], string>>;

const RESULTS = [
  { value: "", label: t("すべて") },
  { value: "success", label: t("成功") },
  { value: "failure", label: t("失敗") },
];

const ACTORS: Record<string, string> = {
  user: t("ユーザー"),
  service_account: t("サービスアカウント"),
  system: t("システム"),
  operator_cli: t("運営者の CLI"),
  anonymous: t("匿名"),
};

function Result({ e }: { e: AuditEvent }) {
  return e.result === "success" ? <Status kind="ok">{t("成功")}</Status> : <Status kind="warn">{e.result === "failure" ? t("失敗") : e.result}</Status>;
}

function Actor({ e }: { e: AuditEvent }) {
  const label = ACTORS[e.actor.type] ?? e.actor.type;
  if (!e.actor.id) return <>{label}</>;
  return (
    <>
      {label}{" "}
      {e.actor.type === "user" ? (
        <a href={hashHref("user", e.actor.id)}>
          <code>{e.actor.id}</code>
        </a>
      ) : (
        <code>{e.actor.id}</code>
      )}
    </>
  );
}

/** details の *_id（対象）を短く並べる。 */
function targets(e: AuditEvent): string {
  if (!e.details) return "";
  return Object.entries(e.details)
    .filter(([k, v]) => k.endsWith("_id") && typeof v === "string")
    .map(([k, v]) => `${k}=${v as string}`)
    .join(" ");
}

const columns: DataColumn<AuditEvent>[] = [
  {
    id: "time",
    name: t("日時"),
    isRowHeader: true,
    render: (e) => <a href={hashHref("audit", e.id)}>{formatDayTime(e.time)}</a>,
  },
  { id: "type", name: t("種類"), render: (e) => <code>{e.type}</code> },
  { id: "result", name: t("結果"), render: (e) => <Result e={e} /> },
  { id: "actor", name: t("誰が"), render: (e) => <Actor e={e} /> },
  { id: "targets", name: t("対象"), render: (e) => <span className="iam-muted">{targets(e)}</span> },
];

/**
 * 監査ログ（管理 API の GET /v1/admin/audit-events。ADR 0100）。権限 audit:read。照会そのものも audit.read として残る。
 * IP と User-Agent は切り詰めた値だけを出す（全文の復号は、いまは画面から行わない）。
 */
export function Audit({ params }: { params: URLSearchParams }) {
  const filter: Filter = {};
  for (const k of FILTER_KEYS) {
    const v = params.get(k);
    if (v) filter[k] = v;
  }
  const key = JSON.stringify(filter);
  // 日時は、入力欄では手元の時刻で持つ
  const toForm = (f: Filter): Filter => ({ ...f, since: toLocalInput(f.since), until: toLocalInput(f.until) });
  const [form, setForm] = useState<Filter>(() => toForm(filter));
  const [dateErrors, setDateErrors] = useState<{ since?: string; until?: string }>({});
  useEffect(() => {
    setForm(toForm(JSON.parse(key) as Filter));
    setDateErrors({});
  }, [key]);

  const list = useCursorList((after) => listAuditEvents(query({ ...filter, limit: 50, after })), [key]);

  function search(ev: FormEvent) {
    ev.preventDefault();
    const next: Record<string, string> = {};
    const errors: typeof dateErrors = {};
    for (const k of FILTER_KEYS) {
      const v = form[k]?.trim();
      if (!v) continue;
      // 触っていない日時は、URL の値（秒まであることがある）のまま残す
      if ((k === "since" || k === "until") && v !== toLocalInput(filter[k])) {
        const time = fromLocalInput(v);
        if (time) next[k] = time;
        else errors[k] = t("この日時はありません。");
      } else next[k] = k === "since" || k === "until" ? (filter[k] ?? "") : v;
    }
    // 触っていない範囲は確かめ直さない（URL の値はミリ秒より細かいことがある）
    const touched = next.since !== filter.since || next.until !== filter.until;
    if (touched && next.since && next.until && new Date(next.since) >= new Date(next.until)) errors.until = t("始まりより後の日時にしてください。");
    setDateErrors(errors);
    if (errors.since || errors.until) return;
    location.hash = hashHref("audit", undefined, next);
  }
  const set = (k: keyof Filter) => (v: string) => {
    setForm((f) => ({ ...f, [k]: v }));
    // 誤りの付いた入力欄があるとブラウザが送信を止めるので、直し始めたら消す
    setDateErrors({});
  };

  return (
    <Panel title={t("監査ログ")}>
      <form className="iam-search" onSubmit={search}>
        <TextField label={t("種類（前方一致。login. など）")} value={form.type_prefix ?? ""} onChange={set("type_prefix")} />
        <TextField label={t("対象の ID（ユーザー・Org など）")} value={form.target_id ?? ""} onChange={set("target_id")} />
        <TextField label={t("誰が（ID）")} value={form.actor_id ?? ""} onChange={set("actor_id")} />
        <TextField label={t("ログインの系列（sid）")} value={form.sid ?? ""} onChange={set("sid")} />
        <TextField label={t("いつから")} type="datetime-local" value={form.since ?? ""} onChange={set("since")} errorMessage={dateErrors.since} />
        <TextField label={t("いつまで（この時刻の前まで）")} type="datetime-local" value={form.until ?? ""} onChange={set("until")} errorMessage={dateErrors.until} />
        <Select label={t("結果")} options={RESULTS} value={form.result ?? ""} onChange={set("result")} />
        <Button type="submit" variant="primary">
          {t("検索")}
        </Button>
      </form>
      {list.error ? (
        <ErrorNotice error={list.error} onRetry={list.reload} />
      ) : (
        <DataTable
          label={t("監査ログ")}
          columns={columns}
          rows={list.items}
          emptyText={list.isLoading ? t("読み込んでいます…") : t("見つかりませんでした。")}
          onLoadMore={list.hasMore ? list.loadMore : undefined}
          isLoadingMore={list.isLoadingMore}
          loadMoreLabel={t("もっと見る")}
        />
      )}
    </Panel>
  );
}

/** 監査ログの 1 件（GET /v1/admin/audit-events/{id}）。details はそのまま出す。 */
export function AuditDetail({ id }: { id: string }) {
  const [e, setE] = useState<AuditEvent | null>(null);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    setE(null);
    setError(null);
    api<AuditEvent>("GET", at("/audit-events", id)).then(setE, setError);
  }, [id]);

  if (error) return <ErrorNotice error={error} />;
  if (!e) return <p>{t("読み込んでいます…")}</p>;
  const row = (label: string, v: ReactNode) =>
    v ? (
      <>
        <dt>{label}</dt>
        <dd>{v}</dd>
      </>
    ) : null;
  return (
    <>
      <p>
        <a href={hashHref("audit")}>{t("監査ログへ戻る")}</a>
      </p>
      <Panel title={e.type}>
        <dl className="iam-facts">
          {row(t("日時"), formatDayTime(e.time))}
          {row(t("結果"), <Result e={e} />)}
          {row(t("誰が"), <Actor e={e} />)}
          {row("Org", e.org_id)}
          {row(
            t("ログインの系列"),
            e.sid && (
              <a href={hashHref("audit", undefined, { sid: e.sid })}>
                <code>{e.sid}</code>
              </a>
            ),
          )}
          {row(t("IP（切り詰め）"), e.ip)}
          {row(t("ブラウザ"), e.user_agent)}
          {row(t("要求の ID"), e.request_id && <code>{e.request_id}</code>)}
          {row("trace-id", e.trace_id && <code>{e.trace_id}</code>)}
          {row(
            t("チェーン"),
            <>
              <Tag>{"seq " + e.seq}</Tag> <code className="iam-hash">{e.hash}</code>
            </>,
          )}
          {row(t("イベントの ID"), <code>{e.id}</code>)}
        </dl>
      </Panel>
      {e.details && Object.keys(e.details).length > 0 && (
        <Panel title={t("詳しい内容")}>
          <pre className="iam-json">{JSON.stringify(e.details, null, 2)}</pre>
        </Panel>
      )}
    </>
  );
}
