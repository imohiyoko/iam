import { Button, ConfirmDialog, DataTable, Dialog, FormDialog, Panel, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState } from "react";
import { EnrollBody } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { api, fail, type MyPasskey } from "./api";
import { createPasskey, passkeySupported, type CreationOptionsJSON } from "./webauthn";

/** passkey を登録する。最初の強い認証手段なら、onDone にリカバリーコードを渡す。 */
export function PasskeyForm({ onCancel, onDone }: { onCancel?: () => void; onDone: (codes?: string[]) => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  return (
    <StepForm
      submitLabel="passkey を作る"
      onCancel={onCancel}
      onSubmit={async () => {
        const s = await api<{ flow_id: string; options: CreationOptionsJSON }>("POST", "/me/passkeys:start");
        const credential = await createPasskey(s.options).catch(() => fail("passkey_failed"));
        const r = await api<{ recovery_codes?: string[] }>("POST", "/me/passkeys:finish", {
          flow_id: s.flow_id,
          credential,
          name: name.trim() || undefined,
        });
        toast("passkey を登録しました。");
        onDone(r.recovery_codes);
      }}
    >
      <p>指紋や顔、画面ロックの番号でログインできるようになります。この後、ブラウザの案内に従ってください。</p>
      <TextField
        label="名前"
        description="どの端末のものか分かる名前にします（例：自宅のパソコン）。空でもかまいません。"
        value={name}
        onChange={setName}
        maxLength={64}
        autoFocus
      />
    </StepForm>
  );
}

export function Passkeys({ passkeys, available, onChange }: { passkeys: MyPasskey[]; available: boolean; onChange: () => void }) {
  const toast = useToast();
  const columns: DataColumn<MyPasskey>[] = [
    { id: "name", name: "名前", isRowHeader: true, render: (p) => <span className="iam-name">{p.name}</span> },
    { id: "kind", name: "種類", render: (p) => <span className="iam-nowrap">{p.backup_eligible ? "同期する" : "この端末だけ"}</span> },
    { id: "created_at", name: "登録した日時", render: (p) => formatDayTime(p.created_at) },
    { id: "last_used_at", name: "最後に使った日時", render: (p) => (p.last_used_at ? formatDayTime(p.last_used_at) : "まだ") },
    {
      id: "actions",
      name: "操作",
      render: (p) => (
        <span className="iam-row-actions">
          <FormDialog
            trigger={<Button variant="quiet" aria-label={`「${p.name}」の名前を変える`}>名前を変える</Button>}
            title="passkey の名前を変える"
            fields={[{ key: "name", label: "名前", value: p.name, required: true, maxLength: 64, wide: true }]}
            onSave={async (v) => {
              await api("POST", at("/me/passkeys", p.id, ":rename"), { name: v.name });
              toast("名前を変えました。");
              onChange();
            }}
          />
          <ConfirmDialog
            trigger={<Button variant="danger" aria-label={`「${p.name}」を無効にする`}>無効にする</Button>}
            title={`「${p.name}」を無効にしますか`}
            confirmLabel="無効にする"
            tone="danger"
            onConfirm={async () => {
              await api("POST", at("/me/passkeys", p.id, ":revoke"));
              toast("passkey を無効にしました。");
              onChange();
            }}
          >
            この passkey ではログインできなくなり、これでログインしていた端末もログアウトします。同じ passkey は、もう一度は登録できません。
          </ConfirmDialog>
        </span>
      ),
    },
  ];
  if (!available && !passkeys.length) return null;
  return (
    <Panel
      title="passkey"
      action={
        available && passkeySupported ? (
          <Dialog trigger={<Button variant="quiet">passkey を足す</Button>} title="passkey を足す" isDismissable={false}>
            {(close) => (
              <EnrollBody close={close} onChange={onChange}>
                {(done) => <PasskeyForm onCancel={close} onDone={done} />}
              </EnrollBody>
            )}
          </Dialog>
        ) : undefined
      }
    >
      {available && !passkeySupported && <p>このブラウザでは passkey を作れません。</p>}
      <DataTable label="passkey" columns={columns} rows={passkeys} emptyText="passkey はまだありません。" />
    </Panel>
  );
}
