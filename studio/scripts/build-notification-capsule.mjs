import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { CASE_KEYS } from "../src/scripts/notification-case-key.mjs";
import { capsuleEntry, encodeCapsule } from "../src/scripts/notification-capsule-encode.mjs";
import { capsulePaths } from "../src/scripts/notification-capsule-paths.mjs";
import { verifyObservationPin } from "../src/scripts/notification-capsule-pins.mjs";
import { byteDigest } from "../src/scripts/notification-pair-verify.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const dir = new URL("../../evidence/notification-capsule/", import.meta.url);
const entries = await Promise.all(capsulePaths.map(async ([name, path]) => (
  capsuleEntry(name, await readFile(resolve(dist, path)))
)));
const byName = new Map(entries.map((entry) => [entry.name, entry]));
for (const key of CASE_KEYS) {
  const pin = JSON.parse(await readFile(new URL(key.replace("/", "--") + ".json", dir), "utf8"));
  verifyObservationPin(key, pin, byName.get("observation/" + key));
}
const target = resolve(dist, "notification-capsule");
await mkdir(target, { recursive: true });
const output = encodeCapsule(entries);
await writeFile(resolve(target, "capsule.json"), output, "utf8");
await writeFile(resolve(target, "capsule.sha256"), byteDigest(output) + "  capsule.json\n", "utf8");
await copyFile(new URL("../../tools/check-notification-capsule.py", import.meta.url),
  resolve(target, "check-notification-capsule.py"));
