import { Button, Dialog, Panel, TextField, formatDayTime, useToast } from "@imohiyoko/ui";
import { useState } from "react";
import { StepForm } from "./StepForm";
import { api, fail, type Methods } from "./api";

interface FormProps {
  onCancel?: () => void;
  onDone: () => void;
  email: string | undefined;
}

/** パスワードの管理アプリに、どのアカウントのものかを伝える（画面には出さない）。 */
const Username = ({ email }: { email: string | undefined }) => (
  <input type="email" autoComplete="username" value={email ?? ""} readOnly hidden />
);

/** パスワードを決める。hasPassword なら、今のパスワードも確かめる。 */
export function PasswordForm({ onCancel, onDone, email, hasPassword, minLength }: FormProps & { hasPassword: boolean; minLength: number }) {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  return (
    <StepForm
      submitLabel={hasPassword ? "変更する" : "設定する"}
      onCancel={onCancel}
      onSubmit={async () => {
        if (next !== again) fail("password_mismatch");
        await api("POST", "/me/password:set", { password: next, ...(hasPassword ? { current_password: current } : {}) });
        toast(hasPassword ? "パスワードを変更しました。" : "パスワードを設定しました。");
        onDone();
      }}
    >
      <p>変えると、ほかの端末ではログアウトします。</p>
      <Username email={email} />
      {hasPassword && (
        <TextField
          label="今のパスワード"
          type="password"
          autoComplete="current-password"
          value={current}
          onChange={setCurrent}
          maxLength={1024}
          isRequired
          autoFocus
        />
      )}
      <TextField
        label="新しいパスワード"
        description={`${minLength} 文字以上。いくつかの言葉をつなげると、長くても覚えやすくなります。`}
        type="password"
        autoComplete="new-password"
        value={next}
        onChange={setNext}
        maxLength={1024}
        isRequired
        autoFocus={!hasPassword}
      />
      <TextField
        label="新しいパスワード（もう一度）"
        type="password"
        autoComplete="new-password"
        value={again}
        onChange={setAgain}
        maxLength={1024}
        isRequired
      />
    </StepForm>
  );
}

function RemoveForm({ onCancel, onDone, email }: FormProps) {
  const toast = useToast();
  const [current, setCurrent] = useState("");
  return (
    <StepForm
      submitLabel="外す"
      onCancel={onCancel}
      onSubmit={async () => {
        await api("POST", "/me/password:remove", { current_password: current });
        toast("パスワードを外しました。");
        onDone();
      }}
    >
      <p>パスワードではログインできなくなり、ほかの端末ではログアウトします。</p>
      <Username email={email} />
      <TextField
        label="今のパスワード"
        type="password"
        autoComplete="current-password"
        value={current}
        onChange={setCurrent}
        maxLength={1024}
        isRequired
        autoFocus
      />
    </StepForm>
  );
}

export function Password({
  password,
  minLength,
  email,
  onChange,
}: {
  password: Methods["password"];
  minLength: number;
  email: string | undefined;
  onChange: () => void;
}) {
  return (
    <Panel
      title="パスワード"
      action={
        <span className="iam-row-actions">
          <Dialog
            trigger={
              password ? (
                <Button variant="quiet" aria-label="パスワードを変更する">
                  変更する
                </Button>
              ) : (
                <Button variant="quiet" aria-label="パスワードを設定する">
                  設定する
                </Button>
              )
            }
            title={password ? "パスワードを変更する" : "パスワードを設定する"}
            isDismissable={false}
          >
            {(close) => (
              <PasswordForm
                onCancel={close}
                onDone={() => {
                  close();
                  onChange();
                }}
                email={email}
                hasPassword={Boolean(password)}
                minLength={minLength}
              />
            )}
          </Dialog>
          {password && (
            <Dialog
              trigger={
                <Button variant="danger" aria-label="パスワードを外す">
                  外す
                </Button>
              }
              title="パスワードを外す"
              isDismissable={false}
            >
              {(close) => (
                <RemoveForm
                  onCancel={close}
                  onDone={() => {
                    close();
                    onChange();
                  }}
                  email={email}
                />
              )}
            </Dialog>
          )}
        </span>
      }
    >
      <p>
        {password ? `${formatDayTime(password.created_at)} に設定しました。` : "設定していません。メールのコードや passkey でログインできます。"}
      </p>
    </Panel>
  );
}
