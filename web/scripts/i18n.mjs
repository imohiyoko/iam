// 画面の言葉の検査。web/account と web/console のビルドの前に、その中で動かす。
// - t() を通していない日本語が無い
// - en.ts の英語に、日本語が残っていない、{name} の抜けや違いが無い、使っていないものが無い
// 英語の無い言葉は、型の検査（t の引数の型）で止まる。
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";

const ts = createRequire(join(process.cwd(), "package.json"))("typescript");
const JAPANESE = /[\u3000-\u30ff\u4e00-\u9fff\uff00-\uffef]/;
const problems = [];

const parse = (name) => ts.createSourceFile(name, readFileSync(join("src", name), "utf8"), ts.ScriptTarget.Latest, true);
const at = (sf, node) => `src/${sf.fileName}:${sf.getLineAndCharacterOfPosition(node.getStart()).line + 1}`;

const english = new Map();
const en = parse("en.ts");
(function visit(node) {
  if (ts.isPropertyAssignment(node)) english.set(node.name.text, { text: node.initializer.text, node });
  ts.forEachChild(node, visit);
})(en);

const names = (s) => [...s.matchAll(/\{\w+\}/g)].map((m) => m[0]).sort().join();
for (const [key, { text, node }] of english) {
  if (text === undefined) problems.push(`${at(en, node)} 英語は文字列で書く：${key}`);
  else if (JAPANESE.test(text)) problems.push(`${at(en, node)} 英語に日本語が残っている：${text}`);
  else if (names(key) !== names(text)) problems.push(`${at(en, node)} {…} が日本語と合わない：${key}`);
}

const used = new Set();
/** t("…") と t(a ? "…" : "…") の言葉か。 */
function translated(node) {
  let p = node.parent;
  while (ts.isConditionalExpression(p) || ts.isParenthesizedExpression(p)) p = p.parent;
  return ts.isCallExpression(p) && p.expression.getText() === "t";
}
for (const name of readdirSync("src")) {
  if (!/\.tsx?$/.test(name) || name === "en.ts") continue;
  const sf = parse(name);
  (function visit(node) {
    const text =
      ts.isStringLiteralLike(node) || ts.isJsxText(node) || ts.isTemplateHead(node) || ts.isTemplateMiddleOrTemplateTail(node)
        ? node.text
        : "";
    if (ts.isStringLiteralLike(node) && english.has(node.text) && translated(node)) used.add(node.text);
    else if (JAPANESE.test(text) && !(ts.isStringLiteralLike(node) && translated(node)))
      problems.push(`${at(sf, node)} t() を通していない：${text.trim()}`);
    ts.forEachChild(node, visit);
  })(sf);
}
for (const [key, { node }] of english) if (!used.has(key)) problems.push(`${at(en, node)} 使っていない：${key}`);

if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}
console.log(`画面の言葉 ${english.size} 個に英語がある`);
