import { Button, ConfirmDialog, Dialog, ErrorNotice, Panel, Status, TextField, at, formatDayTime, useToast } from "@imohiyoko/ui";
import { QRCodeSVG } from "qrcode.react";
import { useEffect, useState } from "react";
import { EnrollBody } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { api, type Methods } from "./api";
import { t } from "./i18n";

interface Enrollment {
  flow_id: string;
  secret: string;
  uri: string;
}

/** 認証アプリを登録する。最初の強い認証手段なら、onDone にリカバリーコードを渡す。 */
export function TotpForm({ onCancel, onDone }: { onCancel?: () => void; onDone: (codes?: string[]) => void }) {
  const toast = useToast();
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [code, setCode] = useState("");

  useEffect(() => {
    api<Enrollment>("POST", "/me/totp:start").then(setEnrollment, setError);
  }, []);

  if (error) {
    return (
      <>
        <ErrorNotice error={error} />
        {onCancel && (
          <div className="iam-actions">
            <Button onPress={onCancel}>{t("閉じる")}</Button>
          </div>
        )}
      </>
    );
  }
  if (!enrollment) return <p>{t("準備しています…")}</p>;
  return (
    <StepForm
      submitLabel={t("登録する")}
      onCancel={onCancel}
      onSubmit={async () => {
        const r = await api<{ recovery_codes?: string[] }>("POST", "/me/totp:confirm", { flow_id: enrollment.flow_id, code });
        toast(t("認証アプリを登録しました。"));
        onDone(r.recovery_codes);
      }}
    >
      <p>{t("認証アプリ（Google Authenticator など）でこの QR コードを読み取り、表示された 6 桁のコードを入れてください。")}</p>
      <div className="iam-qr">
        <QRCodeSVG value={enrollment.uri} size={192} title={t("認証アプリに登録する QR コード")} />
      </div>
      <p>
        {t("読み取れないときは、このキーを入力してください：")}
        <span className="iam-secret">{enrollment.secret}</span>
      </p>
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

/** 認証アプリ（TOTP）。登録すると、passkey 以外でのログインでコードも求める。 */
export function Totp({ totp, available, onChange }: { totp: Methods["totp"]; available: boolean; onChange: () => void }) {
  const toast = useToast();
  const current = totp[0];
  if (!available && !current) return null;
  return (
    <Panel
      title={t("認証アプリ（2 段階認証）")}
      action={
        current ? (
          <ConfirmDialog
            trigger={<Button variant="danger">{t("認証アプリを外す")}</Button>}
            title={t("認証アプリを外しますか")}
            confirmLabel={t("外す")}
            tone="danger"
            onConfirm={async () => {
              await api("POST", at("/me/totp", current.id, ":revoke"));
              toast(t("認証アプリを外しました。"));
              onChange();
            }}
          >
            {t("ログインのときに、認証アプリのコードを求めなくなります。別の端末に替えるときは、外した後にもう一度登録してください。")}
          </ConfirmDialog>
        ) : (
          <Dialog
            trigger={<Button variant="quiet">{t("認証アプリを登録する")}</Button>}
            title={t("認証アプリを登録する")}
            isDismissable={false}
          >
            {(close) => (
              <EnrollBody close={close} onChange={onChange}>
                {(done) => <TotpForm onCancel={close} onDone={done} />}
              </EnrollBody>
            )}
          </Dialog>
        )
      }
    >
      {current ? (
        <Status kind="ok">{t("{created_at} に登録しました。", { created_at: formatDayTime(current.created_at) })}</Status>
      ) : (
        <p>{t("登録すると、passkey 以外でログインするときに、認証アプリの 6 桁のコードも確かめます。パスワードやメールを知られても、それだけでは入れなくなります。")}</p>
      )}
    </Panel>
  );
}
