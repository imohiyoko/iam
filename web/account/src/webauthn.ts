// passkey（WebAuthn）の登録と確認。API の options は JSON（バイト列は base64url）なので、ブラウザの形に直して渡し、結果を JSON に戻す。
// PublicKeyCredential.parseCreationOptionsFromJSON・parseRequestOptionsFromJSON と toJSON は、まだ使えないブラウザがあるので使わない。

interface DescriptorJSON {
  id: string;
  type: "public-key";
  transports?: AuthenticatorTransport[];
}

export interface CreationOptionsJSON {
  publicKey: Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials"> & {
    challenge: string;
    user: { id: string; name: string; displayName: string };
    excludeCredentials?: DescriptorJSON[];
  };
}

function decode(s: string): Uint8Array<ArrayBuffer> {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

function encode(buf: ArrayBuffer): string {
  let s = "";
  for (const c of new Uint8Array(buf)) s += String.fromCharCode(c);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** このブラウザで passkey を作れるか。 */
export const passkeySupported = typeof window.PublicKeyCredential === "function";

/** passkey を作り、API に送る形で返す。取りやめたときなどは例外を投げる。 */
export async function createPasskey({ publicKey: o }: CreationOptionsJSON): Promise<unknown> {
  const c = (await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: decode(o.challenge),
      user: { ...o.user, id: decode(o.user.id) },
      excludeCredentials: (o.excludeCredentials ?? []).map((d) => ({ ...d, id: decode(d.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!c) throw new Error("no credential");
  const r = c.response as AuthenticatorAttestationResponse;
  return {
    id: c.id,
    rawId: encode(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: c.getClientExtensionResults(),
    response: {
      clientDataJSON: encode(r.clientDataJSON),
      attestationObject: encode(r.attestationObject),
      transports: r.getTransports?.(),
    },
  };
}

export interface RequestOptionsJSON {
  publicKey: Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials"> & {
    challenge: string;
    allowCredentials?: DescriptorJSON[];
  };
}

/** 登録した passkey で確かめ、API に送る形で返す。 */
export async function getPasskey({ publicKey: o }: RequestOptionsJSON): Promise<unknown> {
  const c = (await navigator.credentials.get({
    publicKey: {
      ...o,
      challenge: decode(o.challenge),
      allowCredentials: (o.allowCredentials ?? []).map((d) => ({ ...d, id: decode(d.id) })),
    },
  })) as PublicKeyCredential | null;
  if (!c) throw new Error("no credential");
  const r = c.response as AuthenticatorAssertionResponse;
  return {
    id: c.id,
    rawId: encode(c.rawId),
    type: c.type,
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
    clientExtensionResults: c.getClientExtensionResults(),
    response: {
      clientDataJSON: encode(r.clientDataJSON),
      authenticatorData: encode(r.authenticatorData),
      signature: encode(r.signature),
      userHandle: r.userHandle ? encode(r.userHandle) : undefined,
    },
  };
}
