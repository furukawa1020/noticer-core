import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { compileChallenge } from "../src/scripts/notification-challenge-rounds.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const playback = JSON.parse(await readFile(resolve(dist, "notification-playback/playback.json"), "utf8"));
const dir = new URL("../../evidence/notification-challenge/", import.meta.url);
const pins = await Promise.all(playback.cases.map(({ case: id }) => {
  if (!/^[a-z0-9-]+\/[a-z0-9-]+$/.test(id)) throw new Error("Invalid source case");
  return readFile(new URL(id.replace("/", "--") + ".json", dir), "utf8").then(JSON.parse);
}));
const compiled = compileChallenge(playback, pins);
const output = resolve(dist, "notification-challenge");
const [page, parent] = await Promise.all([
  readFile(resolve(output, "index.html"), "utf8"),
  readFile(resolve(dist, "notification-playback/index.html"), "utf8"),
]);
if (!page.includes('data-challenge="./challenge.json"')
    || !parent.includes('href="../notification-challenge/"')) throw new Error("Missing challenge link");
await writeFile(resolve(output, "challenge.json"), JSON.stringify(compiled) + "\n", "utf8");
console.log("Verified " + compiled.rounds.length + " prediction rounds against replay evidence");
