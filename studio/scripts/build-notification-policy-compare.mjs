import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { compilePolicyCompare, playbackGrid } from "../src/scripts/notification-policy-compare-grid.mjs";
import { pickExample } from "../src/scripts/notification-policy-compare-state.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const root = resolve(dist, "notification-policy-compare");
const given = new URL("../../evidence/notification-policy-compare/", import.meta.url);
const grid = playbackGrid(JSON.parse(await readFile(resolve(dist, "notification-playback/playback.json"), "utf8")));
const pins = await Promise.all([...grid.keys()].map((id) => readFile(
  new URL(id.replace("/", "--") + ".json", given), "utf8",
).then(JSON.parse)));
const pack = compilePolicyCompare(grid, pins);
const [page, parent] = await Promise.all([
  readFile(resolve(root, "index.html"), "utf8"),
  readFile(resolve(dist, "notification-challenge/index.html"), "utf8"),
]);
if (!page.includes('data-comparisons="./comparisons.json"')
    || !parent.includes('href="../notification-policy-compare/"')
    || !pickExample(pack.pairs, "complete") || !pickExample(pack.pairs, "missing")) {
  throw new Error("Policy comparison route or presets missing");
}
await writeFile(resolve(root, "comparisons.json"), JSON.stringify(pack) + "\n", "utf8");
console.log("Verified " + pack.pairs.length + " comparisons against the same-trial replay grid");
