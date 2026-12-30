import { Button, ErrorNotice, Panel } from "@imohiyoko/ui";
import { useEffect, useState } from "react";
import { PasskeyForm } from "./Passkeys";
import { RecoveryCodeList } from "./RecoveryCodes";
import { StepForm } from "./StepForm";
import { TotpForm } from "./Totp";
import { api, base, fail, type Methods } from "./api";
import { t } from "./i18n";
import { finishLogin } from "./returnTo";
import { getPasskey, passkeySupported, type RequestOptionsJSON } from "./webauthn";

/** 登録した passkey を 2 要素目として確かめ、通常のセッションに替える。 */
async function confirmPasskey() {
  const s = await api<{ flow_id: string; options: RequestOptionsJSON }>("POST", "/login/second-factor/passkey:start");
  const credential = await getPasskey(s.options).catch(() => fail("passkey_get_failed"));
  await api("POST", "/login/second-factor:verify", { flow_id: s.flow_id, credential });
}

type Kind = "passkey" | "totp";

/** 2 要素目が必須なのに未登録の人が、ログインの途中で登録する（next が enroll。ADR 0163）。 */
export function Enroll() {
  const [methods, setMethods] = useState<Methods | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [kind, setKind] = useState<Kind | null>(null);
  const [registered, setRegistered] = useState<Kind | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        // もう登録を終えている人は、いつもの画面へ
        if ((await fetch(base + "/v1/me")).ok) return finishLogin();
        setMethods(await api<Methods>("GET", "/me/methods"));
      } catch (e) {
        setError(e);
      }
    })();
  }, []);

  const done = (k: Kind) => (c?: string[]) => {
    setRegistered(k);
    if (c?.length) setCodes(c);
    else if (k === "totp") finishLogin();
  };

  if (error) return <ErrorNotice error={error} />;
  if (!methods) return <p>{t("読み込んでいます…")}</p>;
  if (codes) {
    return (
      <Panel title={t("リカバリーコードを保存してください")}>
        <RecoveryCodeList
          codes={codes}
          closeLabel={t("保存したので進む")}
          close={() => (registered === "totp" ? finishLogin() : setCodes(null))}
        />
      </Panel>
    );
  }
  // 登録の途中で読み込み直した人は、登録済みの passkey の確認から続ける
  if (registered === "passkey" || (!kind && methods.passkeys.length > 0)) {
    return (
      <Panel title={t("passkey で確認する")}>
        <StepForm
          submitLabel={t("passkey で確認する")}
          onSubmit={async () => {
            await confirmPasskey();
            finishLogin();
          }}
        >
          <p>{t("登録した passkey で確認すると、ログインが終わります。")}</p>
        </StepForm>
      </Panel>
    );
  }
  const canPasskey = methods.available.passkey && passkeySupported;
  if (!kind) {
    return (
      <Panel title={t("2 段階認証を設定する")}>
        <p>{t("ログインを終えるには、2 段階認証の設定が必要です。どちらかを選んでください。")}</p>
        <p className="iam-row-actions">
          {canPasskey && <Button onPress={() => setKind("passkey")}>{t("passkey を登録する")}</Button>}
          {methods.available.totp && (
            <Button variant={canPasskey ? "quiet" : "primary"} onPress={() => setKind("totp")}>
              {t("認証アプリを登録する")}
            </Button>
          )}
        </p>
        {!canPasskey && !methods.available.totp && <p>{t("この端末で設定できる方法がありません。サポートにお問い合わせください。")}</p>}
      </Panel>
    );
  }
  return (
    <Panel title={kind === "passkey" ? t("passkey を登録する") : t("認証アプリを登録する")}>
      {kind === "passkey" ? (
        <PasskeyForm onCancel={() => setKind(null)} onDone={done("passkey")} />
      ) : (
        <TotpForm onCancel={() => setKind(null)} onDone={done("totp")} />
      )}
    </Panel>
  );
}
