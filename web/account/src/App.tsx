import { AppShell, ErrorNotice, Notice, hashHref, useHashRoute } from "@imohiyoko/ui";
import { useEffect, useState } from "react";
import { AccessHistory } from "./AccessHistory";
import { api, base, type Me } from "./api";

const nav = [{ href: hashHref("activity"), label: "アクセス履歴" }];

export function App() {
  const route = useHashRoute();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api<Me>("GET", "/me").then(setMe, setError);
  }, []);

  const page = route.page || "activity";
  // 失敗したら移らずに理由を出す（セッションが残ったまま、ログアウトしたと思わせない）
  async function logout() {
    try {
      await api("POST", "/logout");
      location.assign(base + "/login");
    } catch (e) {
      setError(e);
    }
  }

  return (
    <AppShell
      nav={nav}
      currentHref={hashHref(page)}
      user={me?.primary_email?.email || undefined}
      onLogout={me ? logout : undefined}
      routeKey={route.key}
    >
      {error ? (
        <ErrorNotice error={error} />
      ) : !me ? (
        <p>読み込んでいます…</p>
      ) : page === "activity" ? (
        <AccessHistory />
      ) : (
        <Notice title="見つかりませんでした">
          <a href={hashHref("activity")}>アクセス履歴へ戻る</a>
        </Notice>
      )}
    </AppShell>
  );
}
