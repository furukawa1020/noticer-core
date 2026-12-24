import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { CASE_KEYS } from "../src/scripts/notification-case-key.mjs";
import { compilePlayback } from "../src/scripts/notification-playback-pack.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const pins = new URL("../../evidence/notification-playback/", import.meta.url);
const entries = await Promise.all(CASE_KEYS.map(async (key) => ({
  key, raw: await readFile(resolve(dist, "notification-cases", key, "observation.json")),
  pin: JSON.parse(await readFile(new URL(key.replace("/", "--") + ".json", pins), "utf8")),
})));
const pack = compilePlayback(entries);
const out = resolve(dist, "notification-playback");
const html = await readFile(resolve(out, "index.html"), "utf8");
const parent = await readFile(resolve(dist, "notification-trace-ledger/index.html"), "utf8");
if (!html.includes('data-playback="./playback.json"')
    || !parent.includes('href="../notification-playback/"')
    || !["divergence", "missing", "equal"].every((mode) => pack.cases.some((row) => row.mode === mode))) {
  throw new Error("Playback routes or example modes are incomplete");
}
await writeFile(resolve(out, "playback.json"), JSON.stringify(pack) + "\n", "utf8");
console.log("Verified playback positions against " + pack.cases.length + " original observations");
