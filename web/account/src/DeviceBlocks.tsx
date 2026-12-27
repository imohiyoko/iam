import { ApiError, ConfirmDialog, DataTable, ErrorNotice, Panel, Button, formatDayTime, at, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useCallback, useEffect, useState } from "react";
import { api, type DeviceBlock } from "./api";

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
    { id: "created_at", name: "締め出した日時", isRowHeader: true, render: (b) => formatDayTime(b.created_at) },
    { id: "expires_at", name: "解除される日時", render: (b) => formatDayTime(b.expires_at) },
    {
      id: "actions",
      name: "操作",
      render: (b) => (
        <ConfirmDialog
          trigger={<Button variant="quiet">締め出しを解く</Button>}
          title="締め出しを解きますか"
          confirmLabel="締め出しを解く"
          onConfirm={async () => {
            await api("POST", at("/me/device-blocks", b.id, ":remove"));
            toast("締め出しを解きました。");
            onChange();
          }}
        >
          その端末から、またこのアカウントにログインできるようになります。
        </ConfirmDialog>
      ),
    },
  ];
  return (
    <Panel title="締め出した端末">
      {error ? (
        <ErrorNotice error={error} onRetry={load} />
      ) : (
        <DataTable
          label="締め出した端末"
          columns={columns}
          rows={blocks ?? []}
          emptyText={blocks ? "締め出した端末はありません。" : "読み込んでいます…"}
        />
      )}
    </Panel>
  );
}
