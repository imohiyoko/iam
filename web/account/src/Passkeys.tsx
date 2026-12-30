import { Button, ConfirmDialog, DataTable, Dialog, FormDialog, Panel, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState } from "react";
import { EnrollBody } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { api, fail, type MyPasskey } from "./api";
import { t } from "./i18n";
import { createPasskey, passkeySupported, type CreationOptionsJSON } from "./webauthn";

/** passkey を登録する。最初の強い認証手段なら、onDone にリカバリーコードを渡す。 */
export function PasskeyForm({ onCancel, onDone }: { onCancel?: () => void; onDone: (codes?: string[]) => void }) {
  const toast = useToast();
  const [name, setName] = useState("");
  return (
    <StepForm
      submitLabel={t("passkey を作る")}
      onCancel={onCancel}
      onSubmit={async () => {
        const s = await api<{ flow_id: string; options: CreationOptionsJSON }>("POST", "/me/passkeys:start");
        const credential = await createPasskey(s.options).catch(() => fail("passkey_failed"));
        const r = await api<{ recovery_codes?: string[] }>("POST", "/me/passkeys:finish", {
          flow_id: s.flow_id,
          credential,
          name: name.trim() || undefined,
        });
        toast(t("passkey を登録しました。"));
        onDone(r.recovery_codes);
      }}
    >
      <p>{t("指紋や顔、画面ロックの番号でログインできるようになります。この後、ブラウザの案内に従ってください。")}</p>
      <TextField
        label={t("名前")}
        description={t("どの端末のものか分かる名前にします（例：自宅のパソコン）。空でもかまいません。")}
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
    { id: "name", name: t("名前"), isRowHeader: true, render: (p) => <span className="iam-name">{p.name}</span> },
    { id: "kind", name: t("種類"), render: (p) => <span className="iam-nowrap">{p.backup_eligible ? t("同期する") : t("この端末だけ")}</span> },
    { id: "created_at", name: t("登録した日時"), render: (p) => formatDayTime(p.created_at) },
    { id: "last_used_at", name: t("最後に使った日時"), render: (p) => (p.last_used_at ? formatDayTime(p.last_used_at) : t("まだ")) },
    {
      id: "actions",
      name: t("操作"),
      render: (p) => (
        <span className="iam-row-actions">
          <FormDialog
            trigger={<Button variant="quiet" aria-label={t("「{name}」の名前を変える", { name: p.name })}>{t("名前を変える")}</Button>}
            title={t("passkey の名前を変える")}
            fields={[{ key: "name", label: t("名前"), value: p.name, required: true, maxLength: 64, wide: true }]}
            onSave={async (v) => {
              await api("POST", at("/me/passkeys", p.id, ":rename"), { name: v.name });
              toast(t("名前を変えました。"));
              onChange();
            }}
          />
          <ConfirmDialog
            trigger={<Button variant="danger" aria-label={t("「{name}」を無効にする", { name: p.name })}>{t("無効にする")}</Button>}
            title={t("「{name}」を無効にしますか", { name: p.name })}
            confirmLabel={t("無効にする")}
            tone="danger"
            onConfirm={async () => {
              await api("POST", at("/me/passkeys", p.id, ":revoke"));
              toast(t("passkey を無効にしました。"));
              onChange();
            }}
          >
            {t("この passkey ではログインできなくなり、これでログインしていた端末もログアウトします。同じ passkey は、もう一度は登録できません。")}
          </ConfirmDialog>
        </span>
      ),
    },
  ];
  if (!available && !passkeys.length) return null;
  return (
    <Panel
      title={t("passkey")}
      action={
        available && passkeySupported ? (
          <Dialog trigger={<Button variant="quiet">{t("passkey を足す")}</Button>} title={t("passkey を足す")} isDismissable={false}>
            {(close) => (
              <EnrollBody close={close} onChange={onChange}>
                {(done) => <PasskeyForm onCancel={close} onDone={done} />}
              </EnrollBody>
            )}
          </Dialog>
        ) : undefined
      }
    >
      {available && !passkeySupported && <p>{t("このブラウザでは passkey を作れません。")}</p>}
      <DataTable label={t("passkey")} columns={columns} rows={passkeys} emptyText={t("passkey はまだありません。")} />
    </Panel>
  );
}
