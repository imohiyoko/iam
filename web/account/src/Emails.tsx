import { Button, ConfirmDialog, DataTable, Dialog, Panel, Tag, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import type { DataColumn } from "@imohiyoko/ui";
import { useState } from "react";
import { StepForm } from "./StepForm";
import { api, type MyEmail } from "./api";

function Add({ close, onChange }: { close: () => void; onChange: () => void }) {
  const toast = useToast();
  const [email, setEmail] = useState("");
  const [flow, setFlow] = useState("");
  const [code, setCode] = useState("");
  if (!flow) {
    return (
      <StepForm
        key="email"
        submitLabel="確認のコードを送る"
        onCancel={close}
        onSubmit={async () => setFlow((await api<{ flow_id: string }>("POST", "/me/emails:start", { email })).flow_id)}
      >
        <TextField
          label="足すメールアドレス"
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
      submitLabel="確かめて足す"
      onCancel={close}
      onSubmit={async () => {
        await api("POST", "/me/emails:verify", { flow_id: flow, code });
        toast("メールアドレスを足しました。");
        close();
        onChange();
      }}
    >
      <p>{`${email} に 6 桁のコードを送りました。数分で期限が切れます。`}</p>
      <TextField
        label="6 桁のコード"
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

const address = (e: MyEmail) => e.email || "（アドレスは保存していません）";

/** メールアドレス。替えるときは、足して、主にして、前のものを消す。 */
export function Emails({ emails, available, onChange }: { emails: MyEmail[]; available: boolean; onChange: () => void }) {
  const toast = useToast();
  const columns: DataColumn<MyEmail>[] = [
    { id: "email", name: "アドレス", isRowHeader: true, render: address },
    {
      id: "state",
      name: "状態",
      render: (e) => (e.primary ? <Tag kind="ok">主</Tag> : e.verified ? "確認済み" : <Tag kind="warn">未確認</Tag>),
    },
    { id: "created_at", name: "足した日時", render: (e) => formatDayTime(e.created_at) },
    {
      id: "actions",
      name: "操作",
      render: (e) =>
        e.primary ? null : (
          <span className="iam-row-actions">
            {e.verified && (
              <ConfirmDialog
                trigger={<Button variant="quiet" aria-label={`${address(e)} を主にする`}>主にする</Button>}
                title="主なメールアドレスを変えますか"
                confirmLabel="主にする"
                onConfirm={async () => {
                  await api("POST", at("/me/emails", e.id, ":make-primary"));
                  toast("主なメールアドレスを変えました。");
                  onChange();
                }}
              >
                {`${address(e)} を主なアドレスにします。使っているサービスにも、次からこのアドレスを伝えます。`}
              </ConfirmDialog>
            )}
            <ConfirmDialog
              trigger={<Button variant="danger" aria-label={`${address(e)} を消す`}>消す</Button>}
              title="メールアドレスを消しますか"
              confirmLabel="消す"
              tone="danger"
              onConfirm={async () => {
                await api("POST", at("/me/emails", e.id, ":remove"));
                toast("メールアドレスを消しました。");
                onChange();
              }}
            >
              {`${address(e)} ではログインできなくなり、お知らせも届かなくなります。`}
            </ConfirmDialog>
          </span>
        ),
    },
  ];
  return (
    <Panel
      title="メールアドレス"
      action={
        available ? (
          <Dialog trigger={<Button variant="quiet">メールアドレスを足す</Button>} title="メールアドレスを足す" isDismissable={false}>
            {(close) => <Add close={close} onChange={onChange} />}
          </Dialog>
        ) : undefined
      }
    >
      <p>ログインとお知らせに使います。変えるときは、新しいアドレスを足して主にしてから、前のアドレスを消してください。</p>
      <DataTable label="メールアドレス" columns={columns} rows={emails} emptyText="メールアドレスはありません。" />
    </Panel>
  );
}
