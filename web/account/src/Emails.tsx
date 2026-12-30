import { Button, ConfirmDialog, DataTable, Dialog, Panel, Tag, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState } from "react";
import { StepForm } from "./StepForm";
import { api, type MyEmail } from "./api";
import { t } from "./i18n";

function Add({ close, onChange }: { close: () => void; onChange: () => void }) {
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [flow, setFlow] = useState("");
  const [code, setCode] = useState("");
  if (!flow) {
    return (
      <StepForm
        key="email"
        submitLabel={t("確認のコードを送る")}
        onCancel={close}
        onSubmit={async () => setFlow((await api<{ flow_id: string }>("POST", "/me/emails:start", { email })).flow_id)}
      >
        <TextField
          label={t("足すメールアドレス")}
          type="email"
          autoComplete="email"
          value={email}
          onChange={setEmail}
          maxLength={254}
          isRequired
          autoFocus
        />
      </StepForm>
    );
  }
  return (
    <StepForm
      key="code"
      submitLabel={t("確かめて足す")}
      onCancel={close}
      onSubmit={async () => {
        await api("POST", "/me/emails:verify", { flow_id: flow, code });
        toast(t("メールアドレスを足しました。"));
        close();
        onChange();
      }}
    >
      <p>{t("{email} に 6 桁のコードを送りました。数分で期限が切れます。", { email })}</p>
      <TextField
        label={t("6 桁のコード")}
        value={code}
        onChange={setCode}
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        maxLength={6}
        isRequired
        autoFocus
      />
    </StepForm>
  );
}

const address = (e: MyEmail) => e.email || t("（アドレスは保存していません）");

/** メールアドレス。替えるときは、足して、主にして、前のものを消す。 */
export function Emails({ emails, available, onChange }: { emails: MyEmail[]; available: boolean; onChange: () => void }) {
  const toast = useToast();
  const columns: DataColumn<MyEmail>[] = [
    { id: "email", name: t("アドレス"), isRowHeader: true, render: address },
    {
      id: "state",
      name: t("状態"),
      render: (e) => (e.primary ? <Tag kind="ok">{t("主")}</Tag> : e.verified ? t("確認済み") : <Tag kind="warn">{t("未確認")}</Tag>),
    },
    { id: "created_at", name: t("足した日時"), render: (e) => formatDayTime(e.created_at) },
    {
      id: "actions",
      name: t("操作"),
      render: (e) =>
        e.primary ? null : (
          <span className="iam-row-actions">
            {e.verified && (
              <ConfirmDialog
                trigger={<Button variant="quiet" aria-label={t("{email} を主にする", { email: address(e) })}>{t("主にする")}</Button>}
                title={t("主なメールアドレスを変えますか")}
                confirmLabel={t("主にする")}
                onConfirm={async () => {
                  await api("POST", at("/me/emails", e.id, ":make-primary"));
                  toast(t("主なメールアドレスを変えました。"));
                  onChange();
                }}
              >
                {t("{email} を主なアドレスにします。使っているサービスにも、次からこのアドレスを伝えます。", { email: address(e) })}
              </ConfirmDialog>
            )}
            <ConfirmDialog
              trigger={<Button variant="danger" aria-label={t("{email} を消す", { email: address(e) })}>{t("消す")}</Button>}
              title={t("メールアドレスを消しますか")}
              confirmLabel={t("消す")}
              tone="danger"
              onConfirm={async () => {
                await api("POST", at("/me/emails", e.id, ":remove"));
                toast(t("メールアドレスを消しました。"));
                onChange();
              }}
            >
              {t("{email} ではログインできなくなり、お知らせも届かなくなります。", { email: address(e) })}
            </ConfirmDialog>
          </span>
        ),
    },
  ];
  return (
    <Panel
      title={t("メールアドレス")}
      action={
        available ? (
          <Dialog trigger={<Button variant="quiet">{t("メールアドレスを足す")}</Button>} title={t("メールアドレスを足す")} isDismissable={false}>
            {(close) => <Add close={close} onChange={onChange} />}
          </Dialog>
        ) : undefined
      }
    >
      <p>{t("ログインとお知らせに使います。変えるときは、新しいアドレスを足して主にしてから、前のアドレスを消してください。")}</p>
      <DataTable label={t("メールアドレス")} columns={columns} rows={emails} emptyText={t("メールアドレスはありません。")} />
    </Panel>
  );
}
