import { ApiError, ConfirmDialog, DataTable, ErrorNotice, Panel, Button, formatDayTime, at, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { api, type DeviceBlock } from "./api";
import { t } from "./i18n";

/** 「自分ではない」で締め出した端末（ADR 0133）。フィーチャー takeover_response が動いていなければ出さない。 */
export function DeviceBlocks({ version, onChange }: { version: number; onChange: () => void }) {
  const toast = useToast();
  const [blocks, setBlocks] = useState<DeviceBlock[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [off, setOff] = useState(false);

  const load = useCallback(() => {
    api<{ blocks: DeviceBlock[] }>("GET", "/me/device-blocks").then(
      (r) => {
        setBlocks(r.blocks);
        setError(null);
      },
      (e: unknown) => {
        if (e instanceof ApiError && e.status === 404) setOff(true);
        else setError(e);
      },
    );
  }, []);
  useEffect(load, [load, version]);

  if (off) return null;
  const columns: DataColumn<DeviceBlock>[] = [
    { id: "created_at", name: t("締め出した日時"), isRowHeader: true, render: (b) => formatDayTime(b.created_at) },
    { id: "expires_at", name: t("解除される日時"), render: (b) => formatDayTime(b.expires_at) },
    {
      id: "actions",
      name: t("操作"),
      render: (b) => (
        <ConfirmDialog
          trigger={<Button variant="quiet">{t("締め出しを解く")}</Button>}
          title={t("締め出しを解きますか")}
          confirmLabel={t("締め出しを解く")}
          onConfirm={async () => {
            await api("POST", at("/me/device-blocks", b.id, ":remove"));
            toast(t("締め出しを解きました。"));
            onChange();
          }}
        >
          {t("その端末から、またこのアカウントにログインできるようになります。")}
        </ConfirmDialog>
      ),
    },
  ];
  return (
    <Panel title={t("締め出した端末")}>
      {error ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : (
        <DataTable
          label={t("締め出した端末")}
          columns={columns}
          rows={blocks ?? []}
          emptyText={blocks ? t("締め出した端末はありません。") : t("読み込んでいます…")}
        />
      )}
    </Panel>
  );
}
