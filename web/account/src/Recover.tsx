import { Button, Panel, TextField } from "@imohiyoko/ui";
import { useState } from "react";
import { PasskeyForm } from "./Passkeys";
import { PasswordForm } from "./Password";
import { RecoveryCodeList } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { TotpForm } from "./Totp";
import { api, type Methods } from "./api";
import { t } from "./i18n";
import { loginHref } from "./returnTo";
import { passkeySupported } from "./webauthn";

type Kind = "password" | "passkey" | "totp";

const kindTitle: Record<Kind, string> = {
  password: t("新しいパスワードを決める"),
  passkey: t("passkey を登録する"),
  totp: t("認証アプリを登録する"),
};

/** 本人確認：メールに届くコードか、保存しておいたリカバリーコード。 */
function Verify({ onVerified }: { onVerified: (email: string) => Promise<void> }) {
  const [email, setEmail] = useState("");
  const [step, setStep] = useState<"start" | "email" | "code">("start");
  const [flow, setFlow] = useState("");
  const [code, setCode] = useState("");
  const back = () => {
    setStep("start");
    setCode("");
  };
  if (step === "start") {
    return (
      <Panel title={t("ログインできないとき")}>
        <StepForm
          key="start"
          submitLabel={t("メールでコードを受け取る")}
          cancelLabel={t("ログインの画面へ戻る")}
          onCancel={() => location.assign(loginHref())}
          onSubmit={async () => {
            setFlow((await api<{ flow_id: string }>("POST", "/recovery/email:start", { email })).flow_id);
            setStep("email");
          }}
        >
          <p>{t("パスワードを忘れたときや、passkey・認証アプリを使えなくなったときに、本人か確かめてから新しいログインの手段を登録します。")}</p>
          <TextField
            label={t("メールアドレス")}
            type="email"
            autoComplete="username"
            value={email}
            onChange={setEmail}
            maxLength={254}
            isRequired
            autoFocus
          />
        </StepForm>
        <p>
          {t("メールを受け取れないときは、")}
          <Button variant="quiet" onPress={() => setStep("code")}>
            {t("リカバリーコードを使う")}
          </Button>
        </p>
      </Panel>
    );
  }
  if (step === "email") {
    return (
      <Panel title={t("メールを確かめる")}>
        <StepForm
          key="email"
          submitLabel={t("確かめる")}
          cancelLabel={t("戻る")}
          onCancel={back}
          onSubmit={async () => {
            await api("POST", "/recovery/email:verify", { flow_id: flow, code });
            await onVerified(email);
          }}
        >
          <p>{t("{email} が登録されていれば、6 桁のコードを送りました。数分で期限が切れます。", { email })}</p>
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
      </Panel>
    );
  }
  return (
    <Panel title={t("リカバリーコードを使う")}>
      <StepForm
        key="code"
        submitLabel={t("確かめる")}
        cancelLabel={t("戻る")}
        onCancel={back}
        onSubmit={async () => {
          await api("POST", "/recovery/code:redeem", { email, code: code.trim() });
          await onVerified(email);
        }}
      >
        <TextField
          label={t("メールアドレス")}
          type="email"
          autoComplete="username"
          value={email}
          onChange={setEmail}
          maxLength={254}
          isRequired
          autoFocus
        />
        <TextField
          label={t("リカバリーコード")}
          description={t("保存しておいたコードのうち、まだ使っていない 1 つを入れてください。")}
          autoComplete="off"
          value={code}
          onChange={setCode}
          maxLength={64}
          isRequired
        />
      </StepForm>
    </Panel>
  );
}

/** 復旧（4.12、ADR 0163）：本人確認 → 新しい手段の登録 → 完了（全セッションの失効と新しいリカバリーコード）→ ログイン。 */
export function Recover() {
  const [email, setEmail] = useState("");
  const [methods, setMethods] = useState<Methods | null>(null);
  const [kind, setKind] = useState<Kind | null>(null);
  const [registered, setRegistered] = useState(false);
  const [codes, setCodes] = useState<string[] | null>(null);

  if (codes) {
    return (
      <Panel title={t("新しいログインの手段を登録しました")}>
        <p>
          {t("ログインしていた端末は、すべてログアウトしました。前からある passkey や認証アプリは残っています。失くしたものは、ログインした後に「ログインと安全」で無効にしてください。")}
        </p>
        <RecoveryCodeList codes={codes} closeLabel={t("保存したのでログインする")} close={() => location.assign(loginHref())} />
      </Panel>
    );
  }
  if (!methods) {
    return (
      <Verify
        onVerified={async (e) => {
          setMethods(await api<Methods>("GET", "/me/methods"));
          setEmail(e);
        }}
      />
    );
  }
  const complete = async () =>
    setCodes((await api<{ recovery_codes: string[] }>("POST", "/recovery:complete")).recovery_codes);
  if (registered) {
    return (
      <Panel title={t("復旧を終える")}>
        <StepForm submitLabel={t("復旧を終える")} onSubmit={complete}>
          <p>{t("新しい手段を登録しました。続けると、ログインしていたすべての端末をログアウトさせ、新しいリカバリーコードを出します。")}</p>
        </StepForm>
      </Panel>
    );
  }
  const { available } = methods;
  const kinds: Kind[] = [
    ...(available.password ? (["password"] as const) : []),
    ...(available.passkey && passkeySupported ? (["passkey"] as const) : []),
    ...(available.totp && !methods.totp.length ? (["totp"] as const) : []),
  ];
  if (!kind) {
    return (
      <Panel title={t("新しいログインの手段を登録する")}>
        <p>{t("本人であることを確かめました。新しく使う手段を選んでください。")}</p>
        <p className="iam-row-actions">
          {kinds.map((k, i) => (
            <Button key={k} variant={i ? "quiet" : "primary"} onPress={() => setKind(k)}>
              {kindTitle[k]}
            </Button>
          ))}
        </p>
        {!kinds.length && <p>{t("この端末で登録できる手段がありません。サポートにお問い合わせください。")}</p>}
      </Panel>
    );
  }
  const form = { onCancel: () => setKind(null), onDone: () => setRegistered(true) };
  return (
    <Panel title={kindTitle[kind]}>
      {kind === "password" ? (
        <PasswordForm {...form} email={email} hasPassword={false} minLength={available.password_min_length ?? 15} />
      ) : kind === "passkey" ? (
        <PasskeyForm {...form} />
      ) : (
        <TotpForm {...form} />
      )}
    </Panel>
  );
}
