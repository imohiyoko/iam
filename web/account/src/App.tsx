import { AppShell, ErrorNotice, Notice, hashHref, useHashRoute } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { AccessHistory } from "./AccessHistory";
import { DataExport } from "./DataExport";
import { Security } from "./Security";
import { Terms, TermsError } from "./Terms";
import { api, base, isOff, type Me, type TermsStatus } from "./api";
import { t } from "./i18n";

export function App() {
  const route = useHashRoute();
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<unknown>(null);
  // 動いているフィーチャーの画面だけをメニューに出す（null なら確かめている途中）
  const [historyOn, setHistoryOn] = useState<boolean | null>(null);
  const [termsOn, setTermsOn] = useState<boolean | null>(null);
  const [terms, setTerms] = useState<TermsStatus | null>(null);
  const [termsError, setTermsError] = useState<unknown>(null);

  const loadTerms = useCallback(
    () =>
      api<TermsStatus>("GET", "/me/terms").then(
        (s) => {
          setTerms(s);
          setTermsError(null);
          setTermsOn(true);
        },
        (e: unknown) => {
          setTermsError(isOff(e) ? null : e);
          setTermsOn(!isOff(e));
        },
      ),
    [],
  );

  useEffect(() => {
    api<Me>("GET", "/me").then((m) => {
      setMe(m);
      void loadTerms();
      // 読めないほかの理由は、履歴の画面が出す
      api("GET", "/me/access-history?limit=1").then(
        () => setHistoryOn(true),
        (e: unknown) => setHistoryOn(!isOff(e)),
      );
    }, setError);
  }, [loadTerms]);

  const pending = terms?.documents.filter((d) => !d.accepted_at).length ?? 0;
  const nav = [
    ...(historyOn ? [{ href: hashHref("activity"), label: t("アクセス履歴") }] : []),
    { href: hashHref("security"), label: t("ログインと安全") },
    ...(termsOn ? [{ href: hashHref("terms"), label: pending ? t("規約（未同意 {pending} 件）", { pending }) : t("規約") }] : []),
    ...(me?.data_export ? [{ href: hashHref("data"), label: t("データの書き出し") }] : []),
  ];
  const ready = me && historyOn !== null && termsOn !== null;
  const page = route.page || (historyOn ? "activity" : "security");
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
      ) : !ready ? (
        <p>{t("読み込んでいます…")}</p>
      ) : page === "activity" && historyOn ? (
        <AccessHistory />
      ) : page === "security" ? (
        <Security email={me.primary_email?.email} onEmailChange={() => void api<Me>("GET", "/me").then(setMe, setError)} />
      ) : page === "terms" && termsError ? (
        <TermsError error={termsError} onRetry={loadTerms} />
      ) : page === "terms" && terms ? (
        <Terms status={terms} onChange={loadTerms} />
      ) : page === "data" && me.data_export ? (
        <DataExport />
      ) : (
        <Notice title={t("見つかりませんでした")}>
          {nav[0] && <a href={nav[0].href}>{t("{label}へ戻る", { label: nav[0].label })}</a>}
        </Notice>
      )}
    </AppShell>
  );
}
