import { Button, ConfirmDialog, DataTable, ErrorNotice, Panel, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { Emails } from "./Emails";
import { Passkeys } from "./Passkeys";
import { Password } from "./Password";
import { RecoveryCodes } from "./RecoveryCodes";
import { Totp } from "./Totp";
import { api, type Methods } from "./api";
import { t } from "./i18n";

interface Other {
  id: string;
  name: string;
  created_at: string;
  revoke: string;
}

/** 連携した外部の ID と、プラグインの認証方式（SMS など）。ここでは見て外すだけで、足すのは API で行う。 */
function Others({ methods, onChange }: { methods: Methods; onChange: () => void }) {
  const toast = useToast();
  const rows: Other[] = [
    ...methods.identities.map((i) => ({
      id: i.id,
      name: t("{connection}（外部の ID）", { connection: i.connection }),
      created_at: i.created_at,
      revoke: at("/me/identities", i.id, ":unlink"),
    })),
    ...methods.credentials.map((c) => ({
      id: c.id,
      name: c.method,
      created_at: c.created_at,
      revoke: at("/me/credentials", c.id, ":revoke"),
    })),
  ];
  if (!rows.length) return null;
  const columns: DataColumn<Other>[] = [
    { id: "name", name: t("手段"), isRowHeader: true, render: (o) => o.name },
    { id: "created_at", name: t("足した日時"), render: (o) => formatDayTime(o.created_at) },
    {
      id: "actions",
      name: t("操作"),
      render: (o) => (
        <ConfirmDialog
          trigger={<Button variant="danger" aria-label={t("{name} を外す", { name: o.name })}>{t("外す")}</Button>}
          title={t("{name} を外しますか", { name: o.name })}
          confirmLabel={t("外す")}
          tone="danger"
          onConfirm={async () => {
            await api("POST", o.revoke);
            toast(t("外しました。"));
            onChange();
          }}
        >
          {t("この手段ではログインできなくなります。")}
        </ConfirmDialog>
      ),
    },
  ];
  return (
    <Panel title={t("そのほかの手段")}>
      <DataTable label={t("そのほかの手段")} columns={columns} rows={rows} />
    </Panel>
  );
}

/** 本人の認証手段の管理（ADR 0162）。直近の本人確認が要る操作は API が判定し、要ればログインの画面へ送る（api.ts）。 */
export function Security({ email, onEmailChange }: { email: string | undefined; onEmailChange: () => void }) {
  const [methods, setMethods] = useState<Methods | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(() => {
    api<Methods>("GET", "/me/methods").then((m) => {
      setMethods(m);
      setError(null);
    }, setError);
  }, []);
  useEffect(load, [load]);

  if (error) return <ErrorNotice error={error} onRetry={load} />;
  if (!methods) return <p>{t("読み込んでいます…")}</p>;
  const { available } = methods;
  const changedEmail = () => {
    load();
    onEmailChange();
  };
  return (
    <>
      <Passkeys passkeys={methods.passkeys} available={available.passkey} onChange={load} />
      {available.password && (
        <Password password={methods.password} minLength={available.password_min_length ?? 15} email={email} onChange={load} />
      )}
      <Totp totp={methods.totp} available={available.totp} onChange={load} />
      {available.recovery_codes && <RecoveryCodes remaining={methods.recovery_codes_remaining} onChange={load} />}
      <Emails emails={methods.emails} available={available.email} onChange={changedEmail} />
      <Others methods={methods} onChange={load} />
    </>
  );
}
