import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { playbackGrid } from "../src/scripts/notification-policy-compare-grid.mjs";
import { compileAtlas } from "../src/scripts/notification-policy-atlas-pack.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const root = resolve(dist, "notification-policy-atlas");
const given = new URL("../../evidence/notification-policy-atlas/", import.meta.url);
const grid = playbackGrid(JSON.parse(await readFile(resolve(dist, "notification-playback/playback.json"), "utf8")));
const pins = await Promise.all([...grid.keys()].map((id) => readFile(
  new URL(id.replace("/", "--") + ".json", given), "utf8",
).then(JSON.parse)));
const atlas = compileAtlas(grid, pins);
const [page, parent] = await Promise.all([
  readFile(resolve(root, "index.html"), "utf8"),
  readFile(resolve(dist, "notification-policy-compare/index.html"), "utf8"),
]);
if (!page.includes('data-atlas="./atlas.json"') || !parent.includes('href="../notification-policy-atlas/"')) {
  throw new Error("Missing policy atlas route");
}
await writeFile(resolve(root, "atlas.json"), JSON.stringify(atlas) + "\n", "utf8");
console.log("Verified " + atlas.records.length + " four-axis records against the original replay");
