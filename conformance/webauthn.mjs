// passkey の登録とログインを、本物のブラウザ（Chromium の仮想の認証器）とホスト型のログイン画面で通す（docs/webauthn-conformance.md）。
//
//   npm ci && npx playwright install chromium
//   node webauthn.mjs
//
// 環境変数：IAM_BIN（ビルド済みの iam。無ければビルドする）
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright");

const ORIGIN = "http://localhost:18090";
const root = path.dirname(import.meta.dirname);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "iam-webauthn-"));
let serve, browser;

function startIAM() {
  let bin = process.env.IAM_BIN;
  if (!bin) {
    bin = `${work}/iam`;
    execFileSync("go", ["build", "-o", bin, "."], { cwd: `${root}/cmd/iam`, stdio: "inherit" });
  }
  const cfg = `${work}/iam.yaml`;
  fs.writeFileSync(cfg, `
dev: true
server: { public_addr: "127.0.0.1:18090", admin_addr: "127.0.0.1:18091", public_url: "${ORIGIN}" }
storage: { driver: sqlite, path: "${work}/iam.db" }
ephemeral: { driver: memory }
keystore: { driver: file, path: "${work}/keys.json" }
event_sink: { driver: stdout }
notifier: { driver: dev }
features: [org, warnings]
realm: { verified_via: [code, admin] }
`);
  const env = { PATH: process.env.PATH, HOME: work };
  const iam = (...a) => execFileSync(bin, a, { env, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  iam("keys", "generate", "-out", `${work}/keys.json`);
  iam("migrate", "-config", cfg);
  const token = iam("operator", "create", "-config", cfg, "-email", "ops@example.com").match(/^one-time login token.*\n(\S+)/m)[1];
  const log = fs.openSync(`${work}/iam.log`, "w");
  serve = spawn(bin, ["serve", "-config", cfg], { env, stdio: ["ignore", log, log] });
  return token;
}

async function ready() {
  for (const end = Date.now() + 30_000; Date.now() < end; await new Promise((r) => setTimeout(r, 200))) {
    if (await fetch(`${ORIGIN}/healthz`).then((r) => r.ok, () => false)) return;
  }
  throw new Error("iam did not start");
}

// authenticator は context に仮想の認証器を付ける。
async function authenticator(page, options = {}) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1",
    transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, ...options } });
  return { cdp, authenticatorId };
}

const finished = (page, p) => page.waitForResponse((r) => r.url().endsWith(p));

async function main() {
  const token = startIAM();
  await ready();
  browser = await chromium.launch({ args: ["--no-proxy-server"] });

  // 登録：運営者が渡したリンクから passkey を登録し、そのままその passkey でログインし直す。
  const first = await browser.newPage();
  const a = await authenticator(first);
  await first.goto(`${ORIGIN}/login/link#token=${token}`);
  await first.locator("#passkey-register").click({ trial: true });
  const [enrolled, relogin] = await Promise.all([finished(first, "/v1/me/passkeys:finish"), finished(first, "/v1/login/passkey:finish"),
    first.click("#passkey-register")]);
  assert.equal(enrolled.ok(), true, "enroll");
  assert.equal(relogin.ok(), true, "login after enrolling");
  const { credentials } = await a.cdp.send("WebAuthn.getCredentials", { authenticatorId: a.authenticatorId });
  assert.equal(credentials.length, 1);
  assert.equal(credentials[0].isResidentCredential, true);
  assert.equal(credentials[0].rpId, "localhost");
  console.log("ok  register and sign in");

  // ログイン：Cookie の無いブラウザで、同じ passkey だけで入る。
  const signIn = async (name, want, options, change = (c) => c) => {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    const v = await authenticator(page, options);
    await v.cdp.send("WebAuthn.addCredential", { authenticatorId: v.authenticatorId, credential: change({ ...credentials[0] }) });
    await page.goto(`${ORIGIN}/login`);
    const done = finished(page, "/v1/login/passkey:finish");
    done.catch(() => {});
    await page.click("#passkey-login");
    if (want === null) {
      // ブラウザが認証器の時点で断り、サーバーには送らない。
      await page.locator("#message.error").waitFor();
    } else {
      assert.equal((await done).status(), want, name);
      const session = (await ctx.cookies()).some((c) => c.httpOnly);
      assert.equal(session, want === 200, `${name}: session cookie`);
    }
    await ctx.close();
    console.log(`ok  ${name}`);
  };
  const { signCount } = credentials[0];
  await signIn("sign in with the same passkey", 200, {}, (c) => ({ ...c, signCount: signCount + 10 }));
  await signIn("a cloned authenticator (the counter went back) is refused", 401, {}, (c) => ({ ...c, signCount: 1 }));
  await signIn("no user verification is refused", null, { isUserVerified: false }, (c) => ({ ...c, signCount: signCount + 100 }));
  await signIn("an unknown passkey is refused", 401, {}, (c) => ({ ...c, credentialId: Buffer.alloc(16, 7).toString("base64") }));
}

let code = 0;
try {
  await main();
} catch (e) {
  console.error(e);
  try { console.error(fs.readFileSync(`${work}/iam.log`, "utf8").slice(-4000)); } catch { /* まだ起動していない */ }
  code = 1;
} finally {
  await browser?.close();
  serve?.kill();
  fs.rmSync(work, { recursive: true, force: true });
}
process.exit(code);
