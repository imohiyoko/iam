// OpenID Foundation の適合試験を、手元の iam に対して動かす（docs/oidc-conformance.md）。
//
//   npm ci && npx playwright install chromium
//   node run.mjs                 # 全部のプラン
//   node run.mjs basic fapi2     # 名前に basic・fapi2 を含むプランだけ
//
// 1. 試験の本体を compose.yaml で起動し、iam をビルドして、空の DB と TLS の入口（このプロセス）の後ろで動かす
// 2. 管理 API で利用者・属性・連携先を作り、プランごとに別の連携先で並べて進める
// 3. 試験が開くように求めた URL を Chromium で開き、ログインとログアウトの画面を人と同じように操作する
// 4. 結果の指摘を expected.json（理由を付けて受け入れた差異）と比べ、ほかの指摘があれば失敗する。出なくなった差異が残っていても失敗する
//
// 環境変数：IAM_BIN（ビルド済みの iam）、OUT_DIR（結果とスクリーンショット。既定 ./out）、KEEP_SUITE=1（試験の本体を止めない）、
// SUITE_IMAGE・SUITE_NGINX_IMAGE（試験の本体のイメージ。既定は compose.yaml の固定した版）
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import dns from "node:dns/promises";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { plans } from "./plans.mjs";

const { chromium } = createRequire(import.meta.url)("playwright");

const SUITE = "https://suite.localhost:8443";
const ISSUER_HOST = "iam.localhost";
const ISSUER = `https://${ISSUER_HOST}:9443`;
const PUBLIC = "http://127.0.0.1:18080";
const ADMIN = "http://127.0.0.1:18081";
// TLS 1.2 では BCP 195（RFC 9325 4.2）が勧める暗号スイートだけを使う（FAPI 2.0 が求める）。TLS 1.3 はすべて。
const TLS_CIPHERS = ["TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384"].join(":");
const here = import.meta.dirname;
const root = path.dirname(here);
const out = path.resolve(process.env.OUT_DIR || path.join(here, "out"));
const work = fs.mkdtempSync(path.join(os.tmpdir(), "iam-conformance-"));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const stops = [];

// ---- HTTP ----

// request は証明書を確かめずに 127.0.0.1 に繋ぐ（どちらもこの試験のためだけの自己署名）。プロキシの環境変数は見ない。
function request(url, { method = "GET", headers = {}, body } = {}) {
  const u = new URL(url);
  const mod = u.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request({ host: "127.0.0.1", port: u.port, path: u.pathname + u.search, method, servername: u.hostname,
      rejectUnauthorized: false, headers: { host: u.host, ...headers } }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString() }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function json(method, url, body, headers = {}) {
  const r = await request(url, { method, headers: { ...(body === undefined ? {} : { "content-type": "application/json" }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status < 200 || r.status > 299) throw new Error(`${method} ${url}: ${r.status} ${r.text.slice(0, 500)}`);
  return r.text ? JSON.parse(r.text) : null;
}

async function until(what, f, ms) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(500)) {
    try { if (await f()) return; } catch { /* まだ起動していない */ }
  }
  throw new Error(`timeout: ${what}`);
}

// ---- 起動 ----

function certificate() {
  execFileSync("openssl", ["req", "-x509", "-nodes", "-days", "30", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
    "-keyout", `${work}/tls.key`, "-out", `${work}/tls.crt`, "-subj", "/CN=iam-conformance",
    "-addext", `subjectAltName=DNS:${ISSUER_HOST},DNS:suite.localhost`], { stdio: "ignore" });
  fs.chmodSync(`${work}/tls.key`, 0o644); // コンテナの nginx が読む
  fs.chmodSync(work, 0o755);
}

function startSuite() {
  const env = { ...process.env, WORK_DIR: work };
  const compose = (...a) => execFileSync("docker", ["compose", "-f", `${here}/compose.yaml`, ...a], { env, stdio: "inherit" });
  if (!process.env.KEEP_SUITE) stops.push(() => compose("down", "-v", "--timeout", "2"));
  compose("up", "-d");
}

async function startIAM() {
  let bin = process.env.IAM_BIN;
  if (!bin) {
    bin = `${work}/iam`;
    execFileSync("go", ["build", "-o", bin, "."], { cwd: `${root}/cmd/iam`, stdio: "inherit" });
  }
  const cfg = `${work}/iam.yaml`;
  fs.writeFileSync(cfg, fs.readFileSync(`${here}/iam.yaml`, "utf8").replaceAll("${WORK_DIR}", work).replaceAll("${ISSUER}", ISSUER));
  // 渡すのは必要なものだけ。プロキシを通さず、Back-Channel Logout の送り先（試験の本体）の証明書を信じる。
  const env = { PATH: process.env.PATH, HOME: work, SSL_CERT_FILE: `${work}/tls.crt` };
  const iam = (...a) => execFileSync(bin, a, { env, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  iam("keys", "generate", "-out", `${work}/keys.json`);
  iam("migrate", "-config", cfg);
  const link = iam("operator", "create", "-config", cfg, "-email", "ops@example.com").match(/^one-time login token.*\n(\S+)/m)[1];
  const log = fs.openSync(`${out}/iam.log`, "w");
  const p = spawn(bin, ["serve", "-config", cfg], { env, stdio: ["ignore", log, log] });
  stops.push(() => p.kill());
  await until("iam", async () => (await request(`${PUBLIC}/healthz`)).status === 200, 30_000);

  // TLS の入口。試験の本体（コンテナ）からも繋がるように、すべてのインターフェースで待つ。
  const front = https.createServer({ key: fs.readFileSync(`${work}/tls.key`), cert: fs.readFileSync(`${work}/tls.crt`), ciphers: TLS_CIPHERS }, (req, res) => {
    const up = http.request({ host: "127.0.0.1", port: new URL(PUBLIC).port, method: req.method, path: req.url,
      headers: { ...req.headers, "x-forwarded-for": req.socket.remoteAddress, "x-forwarded-proto": "https" } }, (r) => {
      res.writeHead(r.statusCode, r.rawHeaders);
      r.pipe(res);
    });
    up.on("error", (e) => { console.log(`front: ${req.method} ${req.url.slice(0, 80)}: ${e.message}`); res.destroy(); });
    req.pipe(up);
  });
  await new Promise((r) => front.listen(9443, r));
  stops.push(() => { front.closeAllConnections(); front.close(); });

  const r = await json("POST", `${PUBLIC}/v1/login/link:redeem`, { token: link, return_token: true });
  return (method, p2, body) => json(method, ADMIN + p2, body, { authorization: `Bearer ${r.token}` });
}

// ---- 利用者と属性 ----

const claims = {
  name: "Conformance User", given_name: "Conformance", family_name: "User", middle_name: "Test", nickname: "conf",
  preferred_username: "conformance", profile: "https://example.com/conf", picture: "https://example.com/conf.png",
  website: "https://example.com/", gender: "other", birthdate: "2000-01-01", zoneinfo: "Asia/Tokyo", locale: "ja-JP",
  phone_number: "+81312345678", phone_number_verified: true,
  "address.formatted": "1-1 Chiyoda, Tokyo", "address.street_address": "1-1 Chiyoda", "address.locality": "Chiyoda-ku",
  "address.region": "Tokyo", "address.postal_code": "100-0001", "address.country": "JP",
};
const attributeKey = (claim) => claim.replace(".", "_");

async function createUser(admin, email) {
  const password = crypto.randomBytes(18).toString("base64url");
  const salt = crypto.randomBytes(16);
  const b64 = (b) => b.toString("base64").replace(/=+$/, "");
  const hash = `$pbkdf2-sha256$i=600000$${b64(salt)}$${b64(crypto.pbkdf2Sync(password, salt, 600_000, 32, "sha256"))}`;
  const { results: [u] } = await admin("POST", "/v1/admin/users:import", { users: [{ email, email_verified: true, password_hash: hash }] });
  if (u.error) throw new Error(`import ${email}: ${u.error}`);
  await admin("PATCH", `/v1/admin/users/${u.user_id}/attributes`,
    { attributes: Object.fromEntries(Object.entries(claims).map(([k, v]) => [attributeKey(k), v])) });
  return { email, password };
}

// ---- 試験 ----

// operate は開いた画面を、試験の指示どおりに人の代わりに操作する。
async function operate(page, user, module, testId, dir, shots) {
  // 画面が落ち着くまで待つ。ログインの画面なら入力し、ログアウトの確認なら押し、それ以外（連携先に戻った・エラーの画面）で終える。
  for (let i = 0; i < 6; i++) {
    await page.waitForLoadState("networkidle").catch(() => {});
    const here = new URL(page.url());
    const login = here.origin === ISSUER && here.pathname === "/login";
    // ログイン画面の証拠を求めるのは 2 つの試験だけ。ほかの試験は、求める画面（エラー）の代わりにログイン画面を渡すと、そこで終わってしまう。
    if (!login || /-prompt-login$|-max-age-1$/.test(module)) await screenshot(page, testId, dir, shots);
    if (here.origin !== ISSUER) return;
    if (login && module.endsWith("-user-rejects-authentication")) {
      await page.locator("#cancel a").click();
      await page.waitForURL((u) => u.pathname !== "/login", { timeout: 20_000 });
      continue;
    }
    if (here.pathname === "/login" && await page.locator("#app").count()) {
      if (await page.locator("#use-password").isVisible()) await page.click("#use-password");
      await page.fill("#password-email", user.email);
      await page.fill("#password", user.password);
      await Promise.all([page.waitForURL((u) => u.pathname !== "/login", { timeout: 20_000 }), page.click("#password-form button[type=submit]")]);
      continue;
    }
    const logout = page.locator('main#logout button[value="logout"]');
    if (await logout.count()) {
      await Promise.all([page.waitForNavigation(), logout.click()]);
      continue;
    }
    if (await page.locator('main#logout[data-redirect]:not([data-redirect=""])').count()) {
      await page.waitForURL((u) => u.origin !== ISSUER, { timeout: 10_000 });
      continue;
    }
    return;
  }
}

// screenshot は、試験が画面の証拠を求めていれば撮って渡す（結果は REVIEW になり、人が見て判断する）。
async function screenshot(page, testId, dir, shots) {
  const images = await json("GET", `${SUITE}/api/log/${testId}/images`);
  for (const e of images.filter((x) => x.upload && !x.img)) {
    const png = await page.screenshot();
    const file = `${dir}/${testId}-${++shots.n}.png`;
    fs.writeFileSync(file, png);
    await request(`${SUITE}/api/log/${testId}/images/${encodeURIComponent(e.upload)}`,
      { method: "POST", headers: { "content-type": "text/plain" }, body: `data:image/png;base64,${png.toString("base64")}` });
  }
}

async function runModule(browser, plan, planId, module, user, dir) {
  const q = new URLSearchParams({ test: module.testModule, plan: planId, variant: JSON.stringify(module.variant || {}) });
  const { id } = await json("POST", `${SUITE}/api/runner?${q}`);
  // 試験ごとに新しいブラウザ（Cookie なし）で始める。
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, locale: "en-US" });
  const seen = new Set();
  let reopen = module.testModule.endsWith("-reused-request-uri-prior-to-auth-completion-succeeds");
  const shots = { n: 0 };
  let info;
  try {
    for (const end = Date.now() + 90_000; ; await sleep(200)) {
      info = await json("GET", `${SUITE}/api/info/${id}`);
      if (info.status === "FINISHED" || info.status === "INTERRUPTED") break;
      if (Date.now() > end) {
        await request(`${SUITE}/api/runner/${id}`, { method: "DELETE" });
        info.result = "TIMEOUT";
        break;
      }
      const run = await request(`${SUITE}/api/runner/${id}`);
      if (run.status !== 200) continue; // 終わって片付いた
      const { browser: b } = JSON.parse(run.text);
      for (const { url, method } of b?.urlsWithMethod || []) {
        if (seen.has(url)) continue;
        seen.add(url);
        await request(`${SUITE}/api/runner/browser/${id}/visit?${new URLSearchParams({ url })}`, { method: "POST" });
        const page = await ctx.newPage();
        try {
          if (method === "POST") await postForm(page, url);
          else await page.goto(url);
          // 同じ request_uri を 2 度開く試験では、1 度目は開くだけで操作しない（ログイン画面の再読み込みにあたる）。
          if (reopen && page.url().startsWith(`${ISSUER}/login`)) {
            reopen = false;
            seen.delete(url);
          } else {
            await operate(page, user, module.testModule, id, dir, shots);
          }
        } catch (e) {
          console.log(`  ${plan.name} ${module.testModule}: ${String(e).split("\n")[0]} (${page.url().slice(0, 200)})`);
          await page.screenshot({ path: `${dir}/${id}-error.png` }).catch(() => {});
        } finally {
          await page.close();
        }
      }
    }
  } finally {
    await ctx.close();
  }
  const log = await json("GET", `${SUITE}/api/log/${id}`);
  const problems = log.filter((e) => ["FAILURE", "WARNING"].includes(e.result)).map((e) => ({ result: e.result, src: e.src, msg: e.msg }));
  return { module: moduleName(module), id, status: info.status, result: info.result || info.status, problems };
}

// postForm は認可要求を POST で送る（試験が URL のクエリで渡した値をフォームにする）。
async function postForm(page, url) {
  const u = new URL(url);
  const fields = [...u.searchParams].map(([k, v]) => `<input type="hidden" name="${esc(k)}" value="${esc(v)}">`).join("");
  await page.setContent(`<form method="post" action="${esc(u.origin + u.pathname)}">${fields}</form>`);
  await Promise.all([page.waitForNavigation(), page.evaluate(() => document.forms[0].submit())]);
}
const esc = (s) => s.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");

// 同じ試験が1つのプランに条件を変えて2度出ることがあるので、2度目からは番号を付ける（runPlan）。
const moduleName = (m) => m.name || m.testModule;

async function runPlan(browser, admin, plan) {
  const alias = `iam-${plan.name}`;
  const user = await createUser(admin, `${plan.name}@example.com`);
  const ctx = { alias, issuer: ISSUER, suite: SUITE, user, client: (body) => admin("POST", "/v1/admin/clients", body) };
  const config = { alias, description: `iam ${plan.name}`, server: { discoveryUrl: `${ISSUER}/.well-known/openid-configuration` },
    ...(await plan.config(ctx)) };
  const q = new URLSearchParams({ planName: plan.plan, variant: JSON.stringify(plan.variant || {}) });
  const created = await json("POST", `${SUITE}/api/plan?${q}`, config);
  const dir = `${out}/${plan.name}`;
  fs.mkdirSync(dir, { recursive: true });
  const results = [];
  const count = {};
  for (const m of created.modules) {
    const n = (count[m.testModule] = (count[m.testModule] || 0) + 1);
    const r = await runModule(browser, plan, created.id, n > 1 ? { ...m, name: `${m.testModule}#${n}` } : m, user, dir);
    results.push(r);
    fs.writeFileSync(`${dir}/results.json`, JSON.stringify(results, null, 1) + "\n");
    console.log(`${r.result.padEnd(8)} ${plan.name} ${r.module}`);
  }
  const html = await request(`${SUITE}/api/plan/exporthtml/${created.id}`).catch(() => null);
  if (html?.status === 200) fs.writeFileSync(`${dir}/plan.json`, JSON.stringify(created, null, 1));
  return results;
}

// ---- 結果 ----

// compare は、expected.json で受け入れていない指摘と、終わらなかった試験を返す。REVIEW（人が画面を見る）と SKIPPED は指摘が無ければ通す。
// 全部のプランを動かしたときは、もう出なくなった受け入れも返し、expected.json から消させる。
function compare(all, complete) {
  const accepted = JSON.parse(fs.readFileSync(`${here}/expected.json`, "utf8")).accepted.map((a) => ({ ...a, used: false }));
  const match = (name, p) => accepted.filter((a) => a.src === p.src && (!a.msg || p.msg.includes(a.msg)) && (!a.modules || a.modules.includes(name)));
  const diffs = [];
  for (const [plan, results] of Object.entries(all)) {
    for (const r of results) {
      const problems = r.problems.filter((p) => {
        const m = match(`${plan}/${r.module}`, p);
        for (const a of m) a.used = true;
        return !m.length;
      });
      const done = r.status === "FINISHED" && ["PASSED", "WARNING", "REVIEW", "SKIPPED", "FAILED"].includes(r.result);
      if (problems.length || !done || (r.result === "FAILED" && !r.problems.length)) diffs.push({ plan, ...r, problems });
    }
  }
  return { diffs, stale: complete ? accepted.filter((a) => !a.used) : [] };
}

async function main() {
  const only = process.argv.slice(2);
  const selected = plans.filter((p) => !only.length || only.some((o) => p.name.includes(o)));
  if (!selected.length) throw new Error(`no such plan. plans: ${plans.map((p) => p.name).join(", ")}`);
  // iam は Back-Channel Logout をこの名前に送る。ブラウザは *.localhost を自分で解決するが、OS は解決しないことがある。
  await dns.lookup(new URL(SUITE).hostname).catch(() => {
    throw new Error(`cannot resolve ${new URL(SUITE).hostname}: add "127.0.0.1 ${new URL(SUITE).hostname}" to /etc/hosts`);
  });
  fs.mkdirSync(out, { recursive: true });
  certificate();
  startSuite();
  const [admin] = await Promise.all([startIAM(), until("conformance suite", async () => (await request(`${SUITE}/api/server`)).status === 200, 180_000)]);
  for (const c of Object.keys(claims)) {
    await admin("POST", "/v1/admin/attributes", { key: attributeKey(c), type: typeof claims[c], claim: c });
  }
  const browser = await chromium.launch({ args: ["--no-proxy-server"] });
  stops.push(() => browser.close());
  const all = {};
  await Promise.all(selected.map(async (p) => { all[p.name] = await runPlan(browser, admin, p); }));
  fs.writeFileSync(`${out}/results.json`, JSON.stringify(all, null, 1) + "\n");
  const n = {};
  for (const r of Object.values(all).flat()) n[r.result] = (n[r.result] || 0) + 1;
  console.log(`\n${Object.keys(all).length} plans: ${Object.entries(n).map(([k, v]) => `${k} ${v}`).join(", ")}`);
  const { diffs, stale } = compare(all, selected.length === plans.length);
  for (const d of diffs) {
    console.log(`\nunexpected: ${d.plan}/${d.module}: ${d.result} (${d.status})`);
    for (const p of d.problems) console.log(`  ${p.result} ${p.src}: ${p.msg}`);
  }
  for (const a of stale) console.log(`\nno longer reported, remove it from expected.json: ${a.src} ${a.msg || ""}`);
  return diffs.length + stale.length ? 1 : 0;
}

// finish は起動したものを逆の順に止めて終わる。
async function finish(code) {
  for (const s of stops.splice(0).reverse()) {
    try { await s(); } catch (e) { console.error(String(e)); }
  }
  fs.rmSync(work, { recursive: true, force: true });
  process.exit(code);
}
for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => finish(1));

try {
  await finish(await main());
} catch (e) {
  console.error(e);
  await finish(1);
}
