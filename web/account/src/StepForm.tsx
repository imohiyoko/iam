import { Button, errorText } from "@imohiyoko/ui";
import { useState, type ReactNode } from "react";
import { t } from "./i18n";

export interface StepFormProps {
  submitLabel: string;
  /** 送る。例外を投げたら、そのまま理由を出す。 */
  onSubmit: () => Promise<void>;
  /** 無ければ、やめるボタンを出さない。 */
  onCancel?: (() => void) | undefined;
  cancelLabel?: string;
  children: ReactNode;
}

/**
 * ダイアログの中の 1 段の入力。1 つのダイアログで続けて入力してもらうとき（コードの確認など）と、パスワードの保存の
 * 仕組みに欄の意味（autocomplete）を伝えたいときに使う。ほかは部品の FormDialog で足りる。
 */
export function StepForm({ submitLabel, onSubmit, onCancel, cancelLabel = t("やめる"), children }: StepFormProps) {
  const [error, setError] = useState("");
  const [pending, setPending] = useState(false);
  return (
    <form
      className="iam-form"
      onSubmit={async (e) => {
        e.preventDefault();
        if (pending) return;
        setPending(true);
        setError("");
        try {
          await onSubmit();
        } catch (err) {
          setError(errorText(err));
        } finally {
          setPending(false);
        }
      }}
    >
      {children}
      <p className="iam-error" role="alert">
        {error}
      </p>
      <div className="iam-actions">
        {onCancel && (
          <Button variant="quiet" onPress={onCancel} isDisabled={pending}>
            {cancelLabel}
          </Button>
        )}
        <Button type="submit" isPending={pending}>
          {submitLabel}
        </Button>
      </div>
    </form>
  );
}
