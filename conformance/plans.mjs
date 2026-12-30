import crypto from "node:crypto";

// 動かすプラン。公式のプラン（https://gitlab.com/openid/conformance-suite）の名前と条件、連携先の登録。
const callback = (c) => `${c.suite}/test/a/${c.alias}/callback`;

// oidcc は OpenID Connect の OP のプランの設定。連携先は 2 つ（試験の client と client2）と、client_secret_post 用に 1 つ。
async function oidcc(c) {
  const base = `${c.suite}/test/a/${c.alias}`;
  const register = async (name, more = {}) => {
    const r = await c.client({ name, token_endpoint_auth_method: "client_secret", id_token_signed_response_alg: "RS256",
      redirect_uris: [callback(c), `${callback(c)}?dummy1=lorem&dummy2=ipsum`], pkce_optional: true, ...more });
    return { client_id: r.client_id, client_secret: r.client_secret };
  };
  return {
    client: await register("client", { post_logout_redirect_uris: [`${base}/post_logout_redirect`], offline_access: true, ...c.clientExtra?.(base) }),
    client_secret_post: await register("client_secret_post"),
    client2: await register("client2"),
  };
}

// fapi2 は FAPI 2.0 Security Profile のプランの設定。private_key_jwt と DPoP の連携先を 2 つ。保護されたリソースには UserInfo を使う。
async function fapi2(c) {
  const register = async (name) => {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const more = { kid: name, alg: "ES256", use: "sig" };
    const r = await c.client({ name, token_endpoint_auth_method: "private_key_jwt", jwks: { keys: [{ ...publicKey.export({ format: "jwk" }), ...more }] },
      id_token_signed_response_alg: "ES256", dpop_bound_access_tokens: true, fapi2_security_profile: true, offline_access: true,
      redirect_uris: [callback(c), `${callback(c)}?dummy1=lorem&dummy2=ipsum`] });
    return { client_id: r.client_id, scope: "openid email offline_access", jwks: { keys: [{ ...privateKey.export({ format: "jwk" }), ...more }] },
      dpop_signing_alg: "ES256" };
  };
  return { client: await register("client"), client2: await register("client2"), resource: { resourceUrl: `${c.issuer}/oauth2/userinfo` } };
}

const staticClient = { server_metadata: "discovery", client_registration: "static_client" };

export const plans = [
  { name: "config", plan: "oidcc-config-certification-test-plan", config: async () => ({}) },
  { name: "basic", plan: "oidcc-basic-certification-test-plan", variant: staticClient, config: oidcc },
  { name: "formpost-basic", plan: "oidcc-formpost-basic-certification-test-plan", variant: staticClient, config: oidcc },
  { name: "rp-initiated-logout", plan: "oidcc-rp-initiated-logout-certification-test-plan",
    variant: { client_registration: "static_client", response_type: "code" }, config: oidcc },
  { name: "backchannel-logout", plan: "oidcc-backchannel-rp-initiated-logout-certification-test-plan",
    variant: { client_registration: "static_client", response_type: "code" },
    config: (c) => oidcc({ ...c, clientExtra: (base) => ({ backchannel_logout_uri: `${base}/backchannel_logout` }) }) },
  { name: "frontchannel-logout", plan: "oidcc-frontchannel-rp-initiated-logout-certification-test-plan",
    variant: { client_registration: "static_client", response_type: "code" },
    config: (c) => oidcc({ ...c, clientExtra: (base) => ({ frontchannel_logout_uri: `${base}/frontchannel_logout`, frontchannel_logout_session_required: true }) }) },
  { name: "fapi2-sp-dpop", plan: "fapi2-security-profile-final-test-plan",
    variant: { fapi_profile: "plain_fapi", client_auth_type: "private_key_jwt", sender_constrain: "dpop", openid: "openid_connect",
      authorization_request_type: "simple", grant_management: "disabled" },
    config: fapi2 },
];
