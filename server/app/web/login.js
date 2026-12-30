// ホスト型ログイン画面（design.md 2.5）。公開 API の上に作り、同じオリジンの Cookie でセッションを受け取る。
// トークンは URL のフラグメント（#token=...）で受け取り、サーバーのログと Referer に残さない。
"use strict";

(function () {
  const app = document.getElementById("app");
  const messages = JSON.parse(document.getElementById("messages").textContent || "{}");
  const msg = document.getElementById("message");
  // realm を /realms/{slug} で指すときの接頭辞（ADR 0083）。API と戻り先に付ける。
  const base = app.dataset.base || "";

  // 復旧への入口（ADR 0163）は、本人が何かを入れる段でだけ出す。
  const recover = document.getElementById("recover");
  // ログインをやめて連携先に戻るリンク（ADR 0169）。連携先からの認可要求で来たときだけある。
  const cancel = document.getElementById("cancel");

  function show(step) {
    for (const s of document.querySelectorAll("[data-step]")) s.hidden = s.dataset.step !== step;
    if (recover) recover.hidden = !["email", "password", "totp", "passkey2"].includes(step);
    if (cancel) cancel.hidden = !["email", "password", "code", "totp", "passkey2"].includes(step);
  }

  function say(code, isError) {
    if (!code) {
      msg.textContent = "";
      msg.className = "";
      return;
    }
    // realm で足した停止の種別には、共通の文言を出す。
    const fallback = code.startsWith("suspended.") ? messages.suspended : messages.error;
    msg.textContent = messages[code] || fallback || code;
    msg.className = isError ? "error" : "";
  }

  async function post(path, body) {
    const res = await fetch(base + path, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
    let data = {};
    try { data = await res.json(); } catch (_) { /* 本文が無い */ }
    return { ok: res.ok, status: res.status, data };
  }

  function fail(r) {
    say((r.data && r.data.error) || "error", true);
  }

  // 戻り先は同じオリジンのパスだけを許す（オープンリダイレクトを防ぐ）。URL の解析はタブや改行を
  // 取り除くため（"/\t/evil.example" は "//evil.example" になる）、制御文字とバックスラッシュを拒み、
  // 解決した結果のオリジンも確かめる。返すのは絶対 URL にする。パスだけを返すと、ドット区間の正規化で
  // "/a/..//evil.example" の pathname が "//evil.example" になり、遷移のときに外部の URL と解釈される。
  // 外部プロバイダへの往復では戻り先がクエリから消えるので、同じタブの sessionStorage に預ける。
  function returnTo() {
    let r = app.dataset.returnTo || "";
    try {
      if (r) sessionStorage.setItem("iam_return_to", r);
      else if (app.dataset.page === "oauth_callback" || app.dataset.page === "saml_callback") r = sessionStorage.getItem("iam_return_to") || "";
      else sessionStorage.removeItem("iam_return_to"); // 放棄した往復の戻り先を後のログインで使わない
    } catch (_) {}
    return r;
  }

  returnTo();

  function safeReturnTo() {
    const r = returnTo();
    if (!r.startsWith("/") || /[\u0000-\u001f\u007f\\]/.test(r)) return "";
    try {
      const u = new URL(r, window.location.origin);
      return u.origin === window.location.origin ? u.href : "";
    } catch (_) {
      return "";
    }
  }

  function done(r) {
    if (!r.ok) return fail(r);
    // 2要素目を求められたら、認証器アプリのコードを聞く（passkey の2要素目と登録は公開 API で行う。ADR 0050）。
    if (r.data.next === "second_factor") {
      const methods = r.data.second_factor_methods || [];
      const confirm = document.getElementById("passkey-confirm");
      const canTOTP = methods.includes("totp") && document.getElementById("totp-form");
      const showTOTP = () => {
        say("", false);
        show("totp");
        document.getElementById("totp").focus();
      };
      if (methods.includes("passkey") && window.PublicKeyCredential && confirm) {
        // 2要素目の passkey（ブラウザが求めるので、押してもらってから呼ぶ）。登録した認証器が手元に無いこともあるので、
        // 認証アプリのコードも使えるなら切り替えられるようにする。
        say("", false);
        show("passkey2");
        confirm.onclick = () => passkeySecondFactor();
        const useTOTP = document.getElementById("passkey-use-totp");
        if (useTOTP) {
          useTOTP.hidden = !canTOTP;
          useTOTP.onclick = showTOTP;
        }
        return;
      }
      if (canTOTP) return showTOTP();
      show("done");
      return say("second_factor_unsupported", true);
    }
    if (r.data.next === "enroll") {
      // 登録の続きは本人の画面でする。戻り先は sessionStorage に預けてあり、終えたらそこへ戻る（ADR 0163）。
      if (app.dataset.account) return window.location.assign(base + "/account/#/enroll");
      show("done");
      return say("enroll_required", true);
    }
    show("done");
    say((r.data.warnings || []).length ? "warnings" : "done", false);
    const to = safeReturnTo();
    try { sessionStorage.removeItem("iam_return_to"); } catch (_) {}
    if (to) window.location.assign(to);
  }

  // passkey（WebAuthn）。API の options は JSON（バイト列は base64url）なので、ブラウザの形に直して渡し、結果を JSON に戻す。
  function fromB64(s) {
    const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
    return Uint8Array.from(b, (c) => c.charCodeAt(0));
  }

  function toB64(buf) {
    let s = "";
    for (const c of new Uint8Array(buf)) s += String.fromCharCode(c);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function creationOptions(o) {
    const pk = Object.assign({}, o.publicKey);
    pk.challenge = fromB64(pk.challenge);
    pk.user = Object.assign({}, pk.user, { id: fromB64(pk.user.id) });
    pk.excludeCredentials = (pk.excludeCredentials || []).map((c) => Object.assign({}, c, { id: fromB64(c.id) }));
    return { publicKey: pk };
  }

  function requestOptions(o) {
    const pk = Object.assign({}, o.publicKey);
    pk.challenge = fromB64(pk.challenge);
    pk.allowCredentials = (pk.allowCredentials || []).map((c) => Object.assign({}, c, { id: fromB64(c.id) }));
    return { publicKey: pk, mediation: o.mediation };
  }

  function credentialJSON(c) {
    const r = c.response;
    const out = { id: c.id, rawId: toB64(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
      response: { clientDataJSON: toB64(r.clientDataJSON) } };
    if (c.authenticatorAttachment) out.authenticatorAttachment = c.authenticatorAttachment;
    if (r.attestationObject) {
      out.response.attestationObject = toB64(r.attestationObject);
      if (r.getTransports) out.response.transports = r.getTransports();
    } else {
      out.response.authenticatorData = toB64(r.authenticatorData);
      out.response.signature = toB64(r.signature);
      if (r.userHandle) out.response.userHandle = toB64(r.userHandle);
    }
    return out;
  }

  async function passkeyLogin() {
    const r = await post("/v1/login/passkey:start", {});
    if (!r.ok) return fail(r);
    let cred;
    try {
      cred = await navigator.credentials.get(requestOptions(r.data.options));
    } catch (_) {
      return say("passkey_failed", true);
    }
    show("pending");
    const f = await post("/v1/login/passkey:finish", { flow_id: r.data.flow_id, credential: credentialJSON(cred) });
    if (!f.ok) show("email");
    done(f);
  }

  // passkeySecondFactor は2要素目を passkey で確かめる。押すたびに開始 API からやり直し、使い終えたかもしれない flow_id を使い回さない。
  async function passkeySecondFactor() {
    let r;
    try {
      r = await post("/v1/login/second-factor/passkey:start", {});
    } catch (_) {
      return say("error", true);
    }
    if (!r.ok) {
      // セッションが切れた（前の検証が届いて使い終えたときも）なら最初からやり直す。回数の制限なら待ってもらう。
      if (r.status !== 429) show("email");
      return fail(r);
    }
    let cred;
    try {
      cred = await navigator.credentials.get(requestOptions(r.data.options));
    } catch (_) {
      return say("passkey_failed", true);
    }
    show("pending");
    let f;
    try {
      f = await post("/v1/login/second-factor:verify", { flow_id: r.data.flow_id, credential: credentialJSON(cred) });
    } catch (_) {
      // 届いたかどうか分からない。2要素目の画面に戻し、もう一度押せばやり直せるようにする（セッションが切れていれば開始 API が断る）。
      show("passkey2");
      return say("error", true);
    }
    if (!f.ok) {
      // 回数の制限ならセッションは残っているので、2要素目の画面のまま待ってもらう。ほかの失敗は最初からやり直す。
      show(f.status === 429 ? "passkey2" : "email");
      return fail(f);
    }
    done(f);
  }

  // passkeyEnroll は、運営者が渡したリンクのあとに passkey を登録し、それでログインし直す（ADR 0152）。
  // 管理の操作には、この iam に登録した passkey でのログインが要るため。skip なら linked の結果のまま進む。
  function passkeyEnroll(linked) {
    say("", false);
    show("passkey");
    document.getElementById("passkey-skip").onclick = () => done(linked);
    document.getElementById("passkey-register").onclick = async () => {
      const r = await post("/v1/me/passkeys:start", {});
      if (!r.ok) return fail(r);
      let cred;
      try {
        cred = await navigator.credentials.create(creationOptions(r.data.options));
      } catch (_) {
        return say("passkey_failed", true);
      }
      const f = await post("/v1/me/passkeys:finish", { flow_id: r.data.flow_id, credential: credentialJSON(cred) });
      if (!f.ok) return fail(f);
      await passkeyLogin();
    };
  }

  const passkeyButton = document.getElementById("passkey-login");
  if (passkeyButton) {
    if (!window.PublicKeyCredential) passkeyButton.hidden = true;
    passkeyButton.addEventListener("click", () => { say("", false); passkeyLogin(); });
  }

  function fragmentToken() {
    const p = new URLSearchParams(window.location.hash.slice(1));
    history.replaceState(null, "", window.location.pathname + window.location.search);
    return p.get("token") || "";
  }

  const emailForm = document.getElementById("email-form");
  if (emailForm) {
    emailForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await post("/v1/login/email:start", { email: document.getElementById("email").value });
      if (!r.ok) return fail(r);
      say("", false);
      show("code");
      document.getElementById("code").focus();
    });
  }

  // メール + パスワード（フィーチャー password が動いているときだけ画面にある）。入力したアドレスは、切り替えても引き継ぐ。
  const passwordForm = document.getElementById("password-form");
  if (passwordForm) {
    const codeEmail = document.getElementById("email");
    const email = document.getElementById("password-email");
    const password = document.getElementById("password");
    document.getElementById("use-password").addEventListener("click", () => {
      email.value = codeEmail.value;
      say("", false);
      show("password");
      (email.value ? password : email).focus();
    });
    document.getElementById("use-code").addEventListener("click", () => {
      codeEmail.value = email.value;
      password.value = "";
      say("", false);
      show("email");
      codeEmail.focus();
    });
    passwordForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      // 照合には時間がかかる。続けて押して回数の制限を使い切ることと、途中で方式を切り替えることを防ぐ。
      const buttons = [passwordForm.querySelector("button[type=submit]"), document.getElementById("use-code")];
      for (const b of buttons) b.disabled = true;
      say("", false);
      let r;
      try {
        r = await post("/v1/login/password", { email: email.value, password: password.value });
      } catch (_) {
        return say("error", true);
      } finally {
        for (const b of buttons) b.disabled = false;
      }
      password.value = "";
      if (!r.ok) {
        password.focus();
        return say(r.status === 401 ? "password_failed" : (r.data && r.data.error) || "error", true);
      }
      done(r);
    });
  }

  const codeForm = document.getElementById("code-form");
  if (codeForm) {
    codeForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      done(await post("/v1/login/email:verify", { code: document.getElementById("code").value }));
    });
  }

  const totpForm = document.getElementById("totp-form");
  if (totpForm) {
    totpForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      done(await post("/v1/login/second-factor:verify", { totp_code: document.getElementById("totp").value }));
    });
  }

  const restart = document.getElementById("restart");
  if (restart) restart.addEventListener("click", () => { say("", false); show("email"); });

  for (const b of document.querySelectorAll(".provider")) {
    b.addEventListener("click", async () => {
      if (b.dataset.type === "saml") {
        // SAML（ADR 0098）：IdP の応答は ACS（/login/saml/acs）に POST される。
        const r = await post("/v1/login/saml/" + encodeURIComponent(b.dataset.connection) + ":start", {});
        if (!r.ok) return fail(r);
        window.location.assign(r.data.redirect_url);
        return;
      }
      const redirect = window.location.origin + base + "/login/oauth/callback";
      const r = await post("/v1/login/oauth/" + encodeURIComponent(b.dataset.connection) + ":start", { redirect_uri: redirect });
      if (!r.ok) return fail(r);
      window.location.assign(r.data.authorization_url);
    });
  }

  switch (app.dataset.page) {
    case "oauth_callback": {
      const q = new URLSearchParams(window.location.search);
      history.replaceState(null, "", window.location.pathname);
      if (q.get("error") || !q.get("state") || !q.get("code")) { show("email"); say("authentication_failed", true); break; }
      show("pending");
      post("/v1/login/oauth:complete", { state: q.get("state"), code: q.get("code") }).then((r) => {
        if (!r.ok) show("email");
        done(r);
      });
      break;
    }
    case "saml_callback": {
      // ACS に POST された応答を、同じオリジンから完了の API に渡す（フローの Cookie はここで届く）。
      // RelayState が "link." で始まるものは連携のフロー。
      const response = app.dataset.samlResponse || "";
      const relay = app.dataset.relayState || "";
      delete app.dataset.samlResponse;
      history.replaceState(null, "", window.location.pathname);
      if (!response || !relay) { show("email"); say("authentication_failed", true); break; }
      show("pending");
      if (relay.startsWith("link.")) {
        post("/v1/me/identities/saml:complete", { saml_response: response, relay_state: relay }).then((r) => {
          show("done");
          if (!r.ok) return fail(r);
          say("linked", false);
          const to = safeReturnTo();
          try { sessionStorage.removeItem("iam_return_to"); } catch (_) {}
          if (to) window.location.assign(to);
        });
        break;
      }
      post("/v1/login/saml:complete", { saml_response: response, relay_state: relay }).then((r) => {
        if (!r.ok) show("email");
        done(r);
      });
      break;
    }
    case "link": {
      const token = fragmentToken();
      show("pending");
      post("/v1/login/link:redeem", { token }).then((r) => {
        if (!r.ok) show("email");
        const canEnroll = app.dataset.passkey && window.PublicKeyCredential && document.getElementById("passkey-register");
        if (r.ok && !r.data.next && canEnroll) return passkeyEnroll(r);
        done(r);
      });
      break;
    }
    case "magic_link": {
      // メールのリンク。要求したブラウザ（フローの Cookie を持つ）でだけ通る（4.1）。
      const token = fragmentToken();
      show("pending");
      post("/v1/login/email:verify", { token }).then((r) => { if (!r.ok) show("email"); done(r); });
      break;
    }
    default:
      show("email");
      if (app.dataset.reason) say(app.dataset.reason, false);
  }
})();
