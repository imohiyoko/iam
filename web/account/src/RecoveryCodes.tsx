import { Button, Dialog, Panel, useToast } from "@imohiyoko/ui";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { StepForm } from "./StepForm";
import { api } from "./api";
import { t } from "./i18n";

/** リカバリーコードを 1 回だけ見せる（ダイアログの中身）。 */
export function RecoveryCodeList({
  codes,
  close,
  closeLabel = t("保存したので閉じる"),
}: {
  codes: string[];
  close: () => void;
  closeLabel?: string;
}) {
  const toast = useToast();
  return (
    <div className="iam-form">
      <p>
        {t("リカバリーコードです。passkey や認証アプリを使えなくなったときに、1 つにつき 1 回だけ使えます。")}
        <strong>{t("この画面を閉じると、もう表示できません。")}</strong>
        {t("印刷するか、パスワードの管理アプリなどの安全な場所に保存してください。")}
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
              () => toast(t("コピーしました。")),
              () => toast(t("コピーできませんでした。書き写してください。")),
            )
          }
        >
          {t("コピーする")}
        </Button>
        <Button onPress={close}>{closeLabel}</Button>
      </div>
    </div>
  );
}

/**
 * 認証手段を足すダイアログの中身。done にリカバリーコードを渡されたら（最初の強い認証手段のとき）、見せてから閉じる。
 * 読み直すのはダイアログが閉じた後（Escape でも）にする。先に読み直すと、開くボタンごと消えてコードを見せられないことがある。
 */
export function EnrollBody({
  close,
  onChange,
  children,
}: {
  close: () => void;
  onChange: () => void;
  children: (done: (codes?: string[]) => void) => ReactNode;
}) {
  const [codes, setCodes] = useState<string[] | null>(null);
  const changed = useRef(false);
  const latest = useRef(onChange);
  latest.current = onChange;
  useEffect(
    () => () => {
      if (changed.current) latest.current();
    },
    [],
  );
  if (codes) return <RecoveryCodeList codes={codes} close={close} />;
  return children((c) => {
    changed.current = true;
    if (c?.length) setCodes(c);
    else close();
  });
}

function Regenerate({ onCancel, onDone }: { onCancel: () => void; onDone: (codes: string[]) => void }) {
  return (
    <StepForm
      submitLabel={t("作り直す")}
      onCancel={onCancel}
      onSubmit={async () =>
        onDone((await api<{ recovery_codes: string[] }>("POST", "/me/recovery-codes:regenerate")).recovery_codes)
      }
    >
      <p>{t("新しいリカバリーコードを作ります。今までのコードは、すべて使えなくなります。")}</p>
    </StepForm>
  );
}

export function RecoveryCodes({ remaining, onChange }: { remaining: number; onChange: () => void }) {
  return (
    <Panel
      title={t("リカバリーコード::list")}
      action={
        <Dialog
          trigger={<Button variant="quiet">{remaining ? t("作り直す") : t("作る")}</Button>}
          title={t("リカバリーコードを作る")}
          isDismissable={false}
        >
          {(close) => (
            <EnrollBody close={close} onChange={onChange}>
              {(done) => <Regenerate onCancel={close} onDone={done} />}
            </EnrollBody>
          )}
        </Dialog>
      }
    >
      <p>
        {t("ほかの手段でログインできなくなったときに使うコードです。")}
        {remaining ? t("使っていないコードが {remaining} 個あります。", { remaining }) : t("使えるコードはありません。")}
      </p>
    </Panel>
  );
}
