import { Button, ConfirmDialog, Dialog, ErrorNotice, Panel, Status, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import { QRCodeSVG } from "qrcode.react";
import { useEffect, useState } from "react";
import { RecoveryCodeList, useReloadOnClose } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { api, type Methods } from "./api";

interface Enrollment {
  flow_id: string;
  secret: string;
  uri: string;
}

function Setup({ close, onChange }: { close: () => void; onChange: () => void }) {
  const toast = useToast();
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const changed = useReloadOnClose(onChange);

  useEffect(() => {
    api<Enrollment>("POST", "/me/totp:start").then(setEnrollment, setError);
  }, []);

  if (error) {
    return (
      <>
        <ErrorNotice error={error} />
        <div className="iam-actions">
          <Button onPress={close}>閉じる</Button>
        </div>
      </>
    );
  }
  if (codes) return <RecoveryCodeList codes={codes} close={close} />;
  if (!enrollment) return <p>準備しています…</p>;
  return (
    <StepForm
      submitLabel="登録する"
      onCancel={close}
      onSubmit={async () => {
        const r = await api<{ recovery_codes?: string[] }>("POST", "/me/totp:confirm", { flow_id: enrollment.flow_id, code });
        changed();
        toast("認証アプリを登録しました。");
        if (r.recovery_codes?.length) setCodes(r.recovery_codes);
        else close();
      }}
    >
      <p>認証アプリ（Google Authenticator など）でこの QR コードを読み取り、表示された 6 桁のコードを入れてください。</p>
      <div className="iam-qr">
        <QRCodeSVG value={enrollment.uri} size={192} title="認証アプリに登録する QR コード" />
      </div>
      <p>
        読み取れないときは、このキーを入力してください：
        <span className="iam-secret">{enrollment.secret}</span>
      </p>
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

/** 認証アプリ（TOTP）。登録すると、passkey 以外でのログインでコードも求める。 */
export function Totp({ totp, available, onChange }: { totp: Methods["totp"]; available: boolean; onChange: () => void }) {
  const toast = useToast();
  const current = totp[0];
  if (!available && !current) return null;
  return (
    <Panel
      title="認証アプリ（2 段階認証）"
      action={
        current ? (
          <ConfirmDialog
            trigger={<Button variant="danger">認証アプリを外す</Button>}
            title="認証アプリを外しますか"
            confirmLabel="外す"
            tone="danger"
            onConfirm={async () => {
              await api("POST", at("/me/totp", current.id, ":revoke"));
              toast("認証アプリを外しました。");
              onChange();
            }}
          >
            ログインのときに、認証アプリのコードを求めなくなります。別の端末に替えるときは、外した後にもう一度登録してください。
          </ConfirmDialog>
        ) : (
          <Dialog
            trigger={<Button variant="quiet">認証アプリを登録する</Button>}
            title="認証アプリを登録する"
            isDismissable={false}
          >
            {(close) => <Setup close={close} onChange={onChange} />}
          </Dialog>
        )
      }
    >
      {current ? (
        <Status kind="ok">{formatDayTime(current.created_at)} に登録しました。</Status>
      ) : (
        <p>登録すると、passkey 以外でログインするときに、認証アプリの 6 桁のコードも確かめます。パスワードやメールを知られても、それだけでは入れなくなります。</p>
      )}
    </Panel>
  );
}
