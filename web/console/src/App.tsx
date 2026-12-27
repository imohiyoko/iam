import { AppShell, ErrorNotice, Notice, hashHref, useHashRoute } from "@imohiyoko/ui";
import { useEffect, useState } from "react";
import { consoleBase, getSession, logout, type ConsoleSession } from "./api";
import { Audit, AuditDetail } from "./Audit";
import { UserDetail } from "./UserDetail";
import { Users } from "./Users";

const nav = [
  { href: hashHref("users"), label: "ユーザー" },
  { href: hashHref("audit"), label: "監査ログ" },
];

export function App() {
  const route = useHashRoute();
  const [me, setMe] = useState<ConsoleSession | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loggedOut, setLoggedOut] = useState(false);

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
      currentHref={hashHref(page === "user" ? "users" : page)}
      user={me ? me.email || me.sub : undefined}
      onLogout={me ? onLogout : undefined}
      routeKey={route.key}
    >
      {loggedOut ? (
        <Notice title="ログアウトしました">
          <p>運営者の画面からログアウトしました。ブラウザの iam へのログインは残っています。</p>
          <a href={consoleBase + "/auth/login?return_to=" + encodeURIComponent(location.pathname)}>もう一度ログインする</a>
        </Notice>
      ) : error ? (
        <ErrorNotice error={error} />
      ) : !me ? (
        <p>読み込んでいます…</p>
      ) : page === "users" ? (
        <Users />
      ) : page === "user" && route.id ? (
        <UserDetail id={route.id} />
      ) : page === "audit" && route.id ? (
        <AuditDetail id={route.id} />
      ) : page === "audit" ? (
        <Audit params={route.params} />
      ) : (
        <Notice title="見つかりませんでした">
          <a href={hashHref("users")}>ユーザーへ戻る</a>
        </Notice>
      )}
    </AppShell>
  );
}
