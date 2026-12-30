import { AppShell, ErrorNotice, Notice, hashHref, useHashRoute } from "@imohiyoko/ui";
import { useEffect, useState } from "react";
import { consoleBase, getSession, logout, onPasskeyRequired, passkeyLoginHref, type ConsoleSession } from "./api";
import { Audit, AuditDetail } from "./Audit";
import { AppDetail, Apps } from "./Apps";
import { t } from "./i18n";
import { OrgDetail, Orgs } from "./Orgs";
import { Roles } from "./Roles";
import { UserDetail } from "./UserDetail";
import { Users } from "./Users";

const nav = [
  { href: hashHref("users"), label: t("ユーザー::list") },
  { href: hashHref("orgs"), label: t("会社::list") },
  { href: hashHref("apps"), label: t("アプリ") },
  { href: hashHref("roles"), label: t("権限") },
  { href: hashHref("audit"), label: t("監査ログ") },
];

/** 詳細の画面を開いている間、メニューで印を付ける一覧。 */
const LISTS: Record<string, string> = { user: "users", org: "orgs", app: "apps" };

export function App() {
  const route = useHashRoute();
  const [me, setMe] = useState<ConsoleSession | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loggedOut, setLoggedOut] = useState(false);
  const [needPasskey, setNeedPasskey] = useState(false);

  useEffect(() => onPasskeyRequired(() => setNeedPasskey(true)), []);

  useEffect(() => {
    getSession().then(setMe, setError);
  }, []);

  const page = route.page || "users";
  // 失敗したら移らずに理由を出す（セッションが残ったまま、ログアウトしたと思わせない）
  async function onLogout() {
    try {
      await logout();
      // すぐにログインへ送ると、ブラウザのログインが残っているので、そのまま入り直してしまう。ここで止める
      setMe(null);
      setLoggedOut(true);
    } catch (e) {
      setError(e);
    }
  }

  return (
    <AppShell
      nav={nav}
      currentHref={hashHref(LISTS[page] ?? page)}
      user={me ? me.email || me.sub : undefined}
      onLogout={me ? onLogout : undefined}
      routeKey={route.key}
    >
      {loggedOut ? (
        <Notice title={t("ログアウトしました")}>
          <p>{t("運営者の画面からログアウトしました。ブラウザの iam へのログインは残っています。")}</p>
          <a href={consoleBase + "/auth/login?return_to=" + encodeURIComponent(location.pathname)}>{t("もう一度ログインする")}</a>
        </Notice>
      ) : needPasskey ? (
        <Notice title={t("passkey でのログインが要ります")}>
          <p>{t("管理の操作には、この iam に登録した passkey でのログインが要ります。今は passkey 以外の方法でログインしています。")}</p>
          <p>{t("passkey をまだ登録していなければ、ほかの運営者から受け取ったログイン用リンクを開き、その画面で登録してください。")}</p>
          <a href={passkeyLoginHref()}>{t("passkey でログインし直す")}</a>
          {error ? <ErrorNotice error={error} /> : null}
        </Notice>
      ) : error ? (
        <ErrorNotice error={error} />
      ) : !me ? (
        <p>{t("読み込んでいます…")}</p>
      ) : page === "users" ? (
        <Users />
      ) : page === "user" && route.id ? (
        <UserDetail id={route.id} />
      ) : page === "orgs" ? (
        <Orgs />
      ) : page === "org" && route.id ? (
        <OrgDetail key={route.id} id={route.id} />
      ) : page === "apps" ? (
        <Apps issuer={me.issuer} />
      ) : page === "app" && route.id ? (
        <AppDetail key={route.id} id={route.id} issuer={me.issuer} />
      ) : page === "roles" ? (
        <Roles />
      ) : page === "audit" && route.id ? (
        <AuditDetail id={route.id} />
      ) : page === "audit" ? (
        <Audit params={route.params} />
      ) : (
        <Notice title={t("見つかりませんでした")}>
          <a href={hashHref("users")}>{t("ユーザーへ戻る")}</a>
        </Notice>
      )}
    </AppShell>
  );
}
