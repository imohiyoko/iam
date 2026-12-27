// ビルドの前の準備。
// - 前のビルドを消す。outDir の .gitkeep（Node が無くても go:embed が通るように置いている）は残す
// - @imohiyoko/ui の display-init.js を public に写す（<head> で同期に読むので、束ねずにそのまま配る）
import { cpSync, mkdirSync, readdirSync, rmSync } from "node:fs";

const out = new URL("../../../server/app/accountweb/", import.meta.url);
mkdirSync(out, { recursive: true });
for (const name of readdirSync(out)) {
  if (name !== ".gitkeep") rmSync(new URL(name, out), { recursive: true, force: true });
}
const assets = new URL("../public/assets/", import.meta.url);
mkdirSync(assets, { recursive: true });
cpSync(new URL("../node_modules/@imohiyoko/ui/dist/tokens/display-init.js", import.meta.url), new URL("display-init.js", assets));
