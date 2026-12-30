import { Button, Dialog, Panel, useToast } from "@imohiyoko/ui";
import { useEffect, useRef, useState } from "react";
import { StepForm } from "./StepForm";
import { api } from "./api";

/** 中で何かが変わっていたら、ダイアログが閉じた後（Escape でも）に読み直す。先に読み直すと、開くボタンごと消えることがある。 */
export function useReloadOnClose(onChange: () => void) {
  const changed = useRef(false);
  const latest = useRef(onChange);
  latest.current = onChange;
  useEffect(
    () => () => {
      if (changed.current) latest.current();
    },
    [],
  );
  return () => {
    changed.current = true;
  };
}

/** リカバリーコードを 1 回だけ見せる（ダイアログの中身）。 */
export function RecoveryCodeList({ codes, close }: { codes: string[]; close: () => void }) {
  const toast = useToast();
  return (
    <div className="iam-form">
      <p>
        リカバリーコードです。passkey や認証アプリを使えなくなったときに、1 つにつき 1 回だけ使えます。
        <strong>この画面を閉じると、もう表示できません。</strong>
        印刷するか、パスワードの管理アプリなどの安全な場所に保存してください。
      </p>
      <ul className="iam-codes">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="iam-actions">
        <Button
          variant="quiet"
          onPress={() =>
            navigator.clipboard.writeText(codes.join("\n")).then(
              () => toast("コピーしました。"),
              () => toast("コピーできませんでした。書き写してください。"),
            )
          }
        >
          コピーする
        </Button>
        <Button onPress={close}>保存したので閉じる</Button>
      </div>
    </div>
  );
}

function Regenerate({ close, onChange }: { close: () => void; onChange: () => void }) {
  const [codes, setCodes] = useState<string[] | null>(null);
  const changed = useReloadOnClose(onChange);
  if (codes) return <RecoveryCodeList codes={codes} close={close} />;
  return (
    <StepForm
      submitLabel="作り直す"
      onCancel={close}
      onSubmit={async () => {
        const r = await api<{ recovery_codes: string[] }>("POST", "/me/recovery-codes:regenerate");
        changed();
        setCodes(r.recovery_codes);
      }}
    >
      <p>新しいリカバリーコードを作ります。今までのコードは、すべて使えなくなります。</p>
    </StepForm>
  );
}

export function RecoveryCodes({ remaining, onChange }: { remaining: number; onChange: () => void }) {
  return (
    <Panel
      title="リカバリーコード"
      action={
        <Dialog
          trigger={<Button variant="quiet">{remaining ? "作り直す" : "作る"}</Button>}
          title="リカバリーコードを作る"
          isDismissable={false}
        >
          {(close) => <Regenerate close={close} onChange={onChange} />}
        </Dialog>
      }
    >
      <p>
        ほかの手段でログインできなくなったときに使うコードです。
        {remaining ? `使っていないコードが ${remaining} 個あります。` : "使えるコードはありません。"}
      </p>
    </Panel>
  );
}
