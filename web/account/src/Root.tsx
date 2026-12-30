import { AppShell, useHashRoute } from "@imohiyoko/ui";
import { App } from "./App";
import { Enroll } from "./Enroll";
import { Recover } from "./Recover";

/** ログインを終える前の画面（2 要素目の登録・復旧。ADR 0163）は、本人の情報を読む App の外に置く。 */
export function Root() {
  const route = useHashRoute();
  if (route.page !== "enroll" && route.page !== "recover") return <App />;
  return (
    <AppShell nav={[]} currentHref="" routeKey={route.page}>
      {route.page === "enroll" ? <Enroll /> : <Recover />}
    </AppShell>
  );
}
