import { Button, ConfirmDialog, DataTable, ErrorNotice, FormDialog, Panel, Tag, at, formatDayTime, hashHref, useToast } from "@imohiyoko/ui";
import type { DataColumn, FormField, FormValues } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { CONSOLE_CLIENT_ID, api, inputError, lines, resolveUser, type AppAccess, type Client, type Org } from "./api";
import { t } from "./i18n";

const AUTH_METHODS: Record<string, string> = {
  client_secret: t("秘密の値（サーバーのあるアプリ）"),
  private_key_jwt: t("公開鍵の署名（private_key_jwt）"),
  none: t("認証しない（スマートフォンや画面だけのアプリ）"),
  tls_client_auth: t("クライアント証明書（tls_client_auth）"),
  self_signed_tls_client_auth: t("自己署名のクライアント証明書"),
};

/** 画面から選べる認証方式。証明書の方式は照合の項目が要るので、API で登録したものを表示だけする。 */
const SELECTABLE = ["client_secret", "private_key_jwt", "none"];

/** 公開鍵（jwks）を持つ認証方式。ほかの方式で送ると API が断る。 */
const USES_JWKS = ["private_key_jwt", "self_signed_tls_client_auth"];

const ALGS = ["ES256", "ML-DSA-65", "RS256"];

/** はい・いいえで変えられる追加の設定。サーバーで対応する機能が動いていなければ、API が断る。 */
const FLAGS: { key: string; label: string; description: string }[] = [
  { key: "offline_access", label: t("ログアウトの後も使い続ける（offline_access）"), description: t("本人がいない間も動くアプリに") },
  { key: "org_listing", label: t("本人の会社の一覧を読む"), description: t("会社を選ぶ画面を持つアプリに") },
  { key: "jwt_access_tokens", label: t("アクセストークンを JWT で出す"), description: t("取り消しは期限まで届かない") },
  { key: "dpop_bound_access_tokens", label: t("DPoP を求める"), description: t("盗まれたトークンを使わせない") },
  { key: "require_pushed_authorization_requests", label: t("PAR を求める"), description: t("ログインの要求を先にサーバーへ送らせる") },
  { key: "device_authorization_grant", label: t("別の端末での承認を許す"), description: t("テレビやコマンドラインのアプリに") },
  { key: "pkce_optional", label: t("PKCE が無くても受ける"), description: t("PKCE に対応していないアプリをつなぐときだけ") },
];

/** 応答だけの項目を除き、置き換え（PUT）に送る内容にする。画面で扱わない項目も、そのまま送り返して残す。 */
function toInput(c: Client): Record<string, unknown> {
  const { client_id: _id, trust_level: _trust, client_secret: _secret, created_at: _created, updated_at: _updated, ...rest } = c;
  return rest;
}

const fields = (c?: Client): FormField[] => {
  const method = c?.token_endpoint_auth_method ?? "client_secret";
  const methods = SELECTABLE.includes(method) ? SELECTABLE : [method, ...SELECTABLE];
  return [
    { key: "name", label: t("名前"), required: true, wide: true, maxLength: 100, value: c?.name },
    {
      key: "redirect_uris",
      label: t("ログインの後に戻る URL（1 行に 1 つ）"),
      type: "textarea",
      required: !c || c.redirect_uris.length > 0,
      value: c?.redirect_uris.join("\n"),
      description: t("例 https://app.example.com/auth/callback。アプリが送る URL と 1 文字も違わないこと"),
    },
    {
      key: "post_logout_redirect_uris",
      label: t("ログアウトの後に戻る URL（1 行に 1 つ）"),
      type: "textarea",
      value: c?.post_logout_redirect_uris.join("\n"),
    },
    {
      key: "token_endpoint_auth_method",
      label: t("アプリの確かめ方"),
      type: "select",
      required: true,
      wide: true,
      value: method,
      options: methods.map((m) => ({ value: m, label: AUTH_METHODS[m] ?? m })),
    },
    {
      key: "jwks",
      label: t("アプリの公開鍵（JWKS）"),
      type: "textarea",
      value: c?.jwks ? JSON.stringify(c.jwks, null, 2) : "",
      maxLength: 16384,
      description: t("公開鍵の署名を選んだときだけ使う。秘密の鍵は入れない"),
    },
    {
      key: "id_token_signed_response_alg",
      label: t("ID トークンの署名"),
      type: "select",
      required: true,
      value: c?.id_token_signed_response_alg ?? "ES256",
      options: ALGS.map((a) => ({ value: a, label: a })),
      description: t("分からなければ ES256"),
    },
    {
      key: "backchannel_logout_uri",
      label: t("ログアウトを知らせる URL"),
      type: "url",
      maxLength: 2000,
      value: c?.backchannel_logout_uri,
      description: t("空なら知らせない"),
    },
  ];
};

/** 入力を、登録・置き換えの内容にする。base は今の登録（新しく作るなら空）。 */
function fromForm(v: FormValues, base: Record<string, unknown>): Record<string, unknown> {
  const method = String(v.token_endpoint_auth_method);
  const body: Record<string, unknown> = {
    ...base,
    name: v.name,
    redirect_uris: lines(v.redirect_uris),
    post_logout_redirect_uris: lines(v.post_logout_redirect_uris),
    token_endpoint_auth_method: method,
    id_token_signed_response_alg: v.id_token_signed_response_alg,
    backchannel_logout_uri: v.backchannel_logout_uri || undefined,
    jwks: undefined,
  };
  if (method !== "tls_client_auth") for (const k of Object.keys(body)) if (k.startsWith("tls_client_auth_")) delete body[k];
  if (USES_JWKS.includes(method)) {
    try {
      body.jwks = JSON.parse(String(v.jwks));
    } catch {
      throw inputError("invalid_json");
    }
  }
  return body;
}

function Copyable({ value, label }: { value: string; label: string }) {
  const toast = useToast();
  return (
    <span className="iam-copy">
      <code>{value}</code>
      <Button
        variant="quiet"
        aria-label={t("{label}をコピーする", { label })}
        onPress={() =>
          navigator.clipboard.writeText(value).then(
            () => toast(t("コピーしました")),
            () => toast(t("コピーできませんでした。書き写してください。")),
          )
        }
      >
        {t("コピー")}
      </Button>
    </span>
  );
}

/** 作ったときと作り直したときに、秘密の値を 1 度だけ見せる。閉じるまで残す。 */
function Secret({ id, secret, onClose }: { id: string; secret: string; onClose: () => void }) {
  return (
    <Panel title={t("アプリの秘密の値")} action={<Button onPress={onClose}>{t("控えたので閉じる")}</Button>}>
      <div role="status">
        <p>
          <strong>{t("閉じると、この値はもう表示できません。")}</strong>{t("アプリの設定か、秘密の値を置く場所に入れてください。失くしたら作り直せます。")}
        </p>
        <dl className="iam-facts">
          <dt>{t("クライアント ID")}</dt>
          <dd>
            <Copyable value={id} label={t("クライアント ID")} />
          </dd>
          <dt>{t("秘密の値")}</dt>
          <dd>
            <Copyable value={secret} label={t("秘密の値")} />
          </dd>
        </dl>
      </div>
    </Panel>
  );
}

const columns: DataColumn<Client & { id: string }>[] = [
  { id: "name", name: t("名前"), isRowHeader: true, render: (c) => <a className="iam-name" href={hashHref("app", c.client_id)}>{c.name}</a> },
  { id: "client_id", name: t("クライアント ID"), render: (c) => <code>{c.client_id}</code> },
  {
    id: "method",
    name: t("確かめ方"),
    render: (c) => (c.client_id === CONSOLE_CLIENT_ID ? <Tag>{t("組み込み")}</Tag> : (AUTH_METHODS[c.token_endpoint_auth_method] ?? c.token_endpoint_auth_method)),
  },
  { id: "created_at", name: t("登録"), render: (c) => formatDayTime(c.created_at) },
];

/** iam でログインするアプリ（OIDC の連携先）の一覧と登録（管理 API の /v1/admin/clients）。 */
export function Apps({ issuer }: { issuer: string }) {
  const [clients, setClients] = useState<Client[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [made, setMade] = useState<Client | null>(null);
  const toast = useToast();
  const load = useCallback(() => {
    setError(null);
    api<{ clients: Client[] }>("GET", "/clients").then((r) => setClients(r.clients), setError);
  }, []);
  useEffect(load, [load]);

  async function create(v: FormValues) {
    const c = await api<Client>("POST", "/clients", fromForm(v, {}));
    toast(t("登録しました"));
    if (c.client_secret) {
      setMade(c);
      load();
    } else location.hash = hashHref("app", c.client_id);
  }

  if (error) return <ErrorNotice error={error} onRetry={load} />;
  return (
    <>
      {made?.client_secret && <Secret id={made.client_id} secret={made.client_secret} onClose={() => setMade(null)} />}
      <Panel
        title={t("アプリ")}
        action={
          <FormDialog
            title={t("アプリを登録する")}
            intro={t("iam でログインするアプリを登録します。アプリは OIDC（OpenID Connect）に対応している必要があります。")}
            fields={fields()}
            saveLabel={t("登録する")}
            onSave={create}
            trigger={<Button variant="primary">{t("登録する")}</Button>}
          />
        }
      >
        <p>
          {t("アプリの側には、発行者（issuer）として")} <code>{issuer}</code> {t("を設定します。")}
        </p>
        <DataTable
          label={t("アプリ")}
          columns={columns}
          rows={(clients ?? []).map((c) => ({ ...c, id: c.client_id }))}
          emptyText={clients ? t("まだありません。") : t("読み込んでいます…")}
        />
      </Panel>
    </>
  );
}

const YES_NO = [
  { value: "no", label: t("いいえ") },
  { value: "yes", label: t("はい") },
];

/** アプリの詳細。内容の変更、秘密の値の作り直し、使える人の絞り込み、削除。 */
export function AppDetail({ id, issuer }: { id: string; issuer: string }) {
  const [client, setClient] = useState<Client | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [secret, setSecret] = useState("");
  const toast = useToast();
  const load = useCallback(() => {
    setError(null);
    api<Client>("GET", at("/clients", id)).then(setClient, setError);
  }, [id]);
  useEffect(load, [load]);

  /** 保存の直前の登録に重ねる（開いている間にほかの人が変えた項目を戻さないため）。 */
  async function save(change: (now: Record<string, unknown>) => Record<string, unknown>) {
    const now = toInput(await api<Client>("GET", at("/clients", id)));
    const c = await api<Client>("PUT", at("/clients", id), change(now));
    setClient(c);
    if (c.client_secret) setSecret(c.client_secret);
    toast(t("保存しました"));
  }

  if (error) return <ErrorNotice error={error} onRetry={load} back={{ href: hashHref("apps"), label: t("アプリの一覧へ戻る") }} />;
  if (!client) return <p>{t("読み込んでいます…")}</p>;
  const fixed = client.client_id === CONSOLE_CLIENT_ID;
  const on = FLAGS.filter((f) => client[f.key]);
  return (
    <>
      <p className="iam-links">
        <a href={hashHref("apps")}>{t("アプリの一覧へ戻る")}</a>
      </p>
      {secret && <Secret id={client.client_id} secret={secret} onClose={() => setSecret("")} />}
      <Panel
        title={client.name}
        action={
          fixed ? undefined : (
            <FormDialog
              title={t("アプリの内容を変える")}
              fields={fields(client)}
              onSave={(v) => save((now) => fromForm(v, now))}
              trigger={<Button variant="quiet">{t("変える")}</Button>}
            />
          )
        }
      >
        {fixed && <p>{t("この画面そのものの登録です。ここからは変えられません。")}</p>}
        <dl className="iam-facts">
          <dt>{t("クライアント ID")}</dt>
          <dd>
            <Copyable value={client.client_id} label={t("クライアント ID")} />
          </dd>
          <dt>{t("発行者（issuer）")}</dt>
          <dd>
            <Copyable value={issuer} label={t("発行者")} />
          </dd>
          <dt>{t("ログインの後に戻る URL")}</dt>
          <dd>
            <Urls urls={client.redirect_uris} />
          </dd>
          <dt>{t("ログアウトの後に戻る URL")}</dt>
          <dd>
            <Urls urls={client.post_logout_redirect_uris} />
          </dd>
          <dt>{t("確かめ方")}</dt>
          <dd>{AUTH_METHODS[client.token_endpoint_auth_method] ?? client.token_endpoint_auth_method}</dd>
          <dt>{t("ID トークンの署名")}</dt>
          <dd>{client.id_token_signed_response_alg}</dd>
          {client.backchannel_logout_uri && (
            <>
              <dt>{t("ログアウトを知らせる URL")}</dt>
              <dd className="iam-hash">{client.backchannel_logout_uri}</dd>
            </>
          )}
          <dt>{t("登録")}</dt>
          <dd>{formatDayTime(client.created_at)}</dd>
        </dl>
      </Panel>

      {!fixed && (
        <>
          <Panel
            title={t("追加の設定")}
            action={
              <FormDialog
                title={t("追加の設定を変える")}
                intro={t("このサーバーで対応する機能が動いていないものは、「はい」にできません。")}
                fields={FLAGS.map((f) => ({
                  key: f.key,
                  label: f.label,
                  description: f.description,
                  type: "select" as const,
                  wide: true,
                  value: client[f.key] ? "yes" : "no",
                  options: YES_NO,
                }))}
                onSave={(v) => save((now) => ({ ...now, ...Object.fromEntries(FLAGS.map((f) => [f.key, v[f.key] === "yes"])) }))}
                trigger={<Button variant="quiet">{t("変える")}</Button>}
              />
            }
          >
            {on.length === 0 ? (
              <p>{t("ありません。")}</p>
            ) : (
              <ul className="iam-list">
                {on.map((f) => (
                  <li key={f.key}>{f.label}</li>
                ))}
              </ul>
            )}
          </Panel>
          <Access id={id} />
          <Panel title={t("取り消せない操作")}>
            <div className="iam-links">
              {client.token_endpoint_auth_method === "client_secret" && (
                <ConfirmDialog
                  trigger={<Button variant="quiet">{t("秘密の値を作り直す")}</Button>}
                  title={t("秘密の値を作り直す")}
                  confirmLabel={t("作り直す")}
                  tone="danger"
                  onConfirm={async () => setSecret((await api<{ client_secret: string }>("POST", at("/clients", id, ":rotate-secret"))).client_secret)}
                >
                  {t("今の値はすぐに使えなくなります。新しい値をアプリに入れるまで、このアプリへはログインできません。")}
                </ConfirmDialog>
              )}
              <ConfirmDialog
                trigger={<Button variant="danger">{t("アプリを消す")}</Button>}
                title={t("アプリを消す")}
                confirmLabel={t("消す")}
                tone="danger"
                onConfirm={async () => {
                  await api("POST", at("/clients", id, ":delete"));
                  toast(t("消しました"));
                  location.hash = hashHref("apps");
                }}
              >
                {t("「{name}」へは、だれもログインできなくなります。元に戻せません。", { name: client.name })}
              </ConfirmDialog>
            </div>
          </Panel>
        </>
      )}
    </>
  );
}

function Urls({ urls }: { urls: string[] }) {
  if (urls.length === 0) return <>{t("なし")}</>;
  return (
    <ul className="iam-plain">
      {urls.map((u) => (
        <li key={u} className="iam-hash">
          {u}
        </li>
      ))}
    </ul>
  );
}

type Kind = "orgs" | "users" | "groups";

const KINDS: { value: Kind; label: string }[] = [
  { value: "orgs", label: t("会社") },
  { value: "users", label: t("人") },
  { value: "groups", label: t("グループ") },
];

/** 会社の名前。取れなければ（権限が無い、消された）ID だけを出す。 */
function OrgLink({ id }: { id: string }) {
  const [name, setName] = useState("");
  useEffect(() => {
    api<Org>("GET", at("/orgs", id)).then(
      (o) => setName(o.name ?? ""),
      () => {},
    );
  }, [id]);
  return <a href={hashHref("org", id)}>{name ? t("{name}（{id}）", { name, id }) : id}</a>;
}

/** アプリを使える会社・人・グループの絞り込み（ADR 0149。/v1/admin/app-access/client/{id}）。 */
function Access({ id }: { id: string }) {
  const [access, setAccess] = useState<AppAccess | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [removing, setRemoving] = useState<{ kind: Kind; id: string } | null>(null);
  const toast = useToast();
  const path = at("/app-access/client", id);
  const load = useCallback(() => {
    setError(null);
    api<AppAccess>("GET", path).then(setAccess, setError);
  }, [path]);
  useEffect(load, [load]);

  /** API はまるごと置き換えるので、直前に読んだものに 1 つだけ足す・除く。 */
  async function change(kind: Kind, f: (now: string[]) => string[]) {
    const now = await api<AppAccess>("GET", path);
    const next = { orgs: now.orgs, groups: now.groups, users: now.users, [kind]: f(now[kind]) };
    setAccess(await api<AppAccess>("PUT", path, next));
  }

  async function add(v: FormValues) {
    const kind = v.kind as Kind;
    const target = kind === "users" ? await resolveUser(String(v.target)) : String(v.target).trim();
    await change(kind, (now) => (now.includes(target) ? now : [...now, target]));
    toast(t("足しました"));
  }

  const rows = access ? KINDS.flatMap((k) => access[k.value].map((x) => ({ kind: k.value, label: k.label, id: x }))) : [];
  return (
    <Panel
      title={t("使える人")}
      action={
        access && (
          <FormDialog
            title={t("使える相手を足す")}
            intro={
              access.restricted
                ? t("足した相手も、このアプリを使えるようになります。")
                : t("今は全員が使えます。足すと、足した相手だけが使えるようになり、ほかの人はすぐに使えなくなります。")
            }
            fields={[
              { key: "kind", label: t("種類"), type: "select", required: true, value: "orgs", options: KINDS },
              {
                key: "target",
                label: t("相手"),
                required: true,
                maxLength: 254,
                description: t("会社とグループは ID、人はメールアドレスかユーザー ID"),
              },
            ]}
            saveLabel={t("足す")}
            onSave={add}
            trigger={<Button>{t("足す")}</Button>}
          />
        )
      }
    >
      {error ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : !access ? (
        <p>{t("読み込んでいます…")}</p>
      ) : !access.restricted ? (
        <p>{t("全員が使えます。")}</p>
      ) : (
        <>
          <p>{rows.length ? t("次の相手だけが使えます。会社は、その会社としてログインしたときだけ当たります。") : t("今は、だれも使えません。")}</p>
          <ul className="iam-plain">
            {rows.map((r) => (
              <li key={r.kind + r.id} className="iam-row">
                <span className="iam-hash">
                  <Tag>{r.label}</Tag> {r.kind === "orgs" ? <OrgLink id={r.id} /> : r.kind === "users" ? <a href={hashHref("user", r.id)}>{r.id}</a> : r.id}
                </span>
                <Button variant="quiet" aria-label={t("{id}を外す", { id: r.id })} onPress={() => setRemoving(r)}>
                  {t("外す")}
                </Button>
              </li>
            ))}
          </ul>
          <ConfirmDialog
            trigger={<Button variant="quiet">{t("全員が使えるように戻す")}</Button>}
            title={t("全員が使えるように戻す")}
            confirmLabel={t("戻す")}
            onConfirm={async () => {
              await api("POST", path + ":delete");
              toast(t("全員が使えるようにしました"));
              load();
            }}
          >
            {t("絞り込みを消します。iam にログインできる人は、全員このアプリを使えるようになります。")}
          </ConfirmDialog>
        </>
      )}
      <ConfirmDialog
        isOpen={removing !== null}
        onOpenChange={(open) => {
          if (!open) setRemoving(null);
        }}
        title={t("使える相手から外す")}
        confirmLabel={t("外す")}
        tone="danger"
        onConfirm={async () => {
          if (!removing) return;
          await change(removing.kind, (now) => now.filter((x) => x !== removing.id));
          toast(t("外しました"));
        }}
      >
        {rows.length === 1
          ? t("最後の 1 つなので、外すとだれもこのアプリを使えなくなります。全員が使えるようにするには「全員が使えるように戻す」を選んでください。")
          : t("この相手は、ほかの条件に当たらなければ、すぐにこのアプリを使えなくなります。")}
      </ConfirmDialog>
    </Panel>
  );
}
