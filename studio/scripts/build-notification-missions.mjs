import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { playbackGrid } from "../src/scripts/notification-policy-compare-grid.mjs";
import { readAtlas } from "../src/scripts/notification-policy-atlas-pack.mjs";
import { compileMissions } from "../src/scripts/notification-missions-pack.mjs";
import { MISSIONS } from "../src/scripts/notification-missions-goals.mjs";
import { solveMission } from "../src/scripts/notification-missions-solver.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const out = resolve(dist, "notification-missions");
const pins = new URL("../../evidence/notification-missions/", import.meta.url);
const playback = JSON.parse(await readFile(resolve(dist, "notification-playback/playback.json"), "utf8"));
const atlas = JSON.parse(await readFile(resolve(dist, "notification-policy-atlas/atlas.json"), "utf8"));
const rows = readAtlas(atlas, playbackGrid(playback));
const records = await Promise.all(rows.map(({ case: id }) => readFile(
  new URL(id.replace("/", "--") + ".json", pins), "utf8",
).then(JSON.parse)));
const release = compileMissions(rows, records);
const [page, parent] = await Promise.all([
  readFile(resolve(out, "index.html"), "utf8"),
  readFile(resolve(dist, "notification-policy-atlas/index.html"), "utf8"),
]);
if (!page.includes('data-missions="./missions.json"') || !parent.includes('href="../notification-missions/"')) {
  throw new Error("Missing mission route");
}
for (const mission of MISSIONS) {
  const selection = rows.filter((row) => row.case.split("/")[1] === mission.trial);
  const { fits, least } = solveMission(selection, 15, mission.events, mission.deadline);
  console.log(mission.key + ": " + fits.length + " fits; minimum relaxed goals " + least);
}
await writeFile(resolve(out, "missions.json"), JSON.stringify(release) + "\n", "utf8");
console.log("Verified " + release.cases.length + " mission records against validated replay");
