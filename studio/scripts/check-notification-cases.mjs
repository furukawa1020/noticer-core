import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { CASE_KEYS } from "../src/scripts/notification-case-key.mjs";

const hash = (raw) => createHash("sha256").update(raw).digest("hex");
const at = (...path) => readFile(resolve(process.argv[2], ...path));
if (process.argv.length !== 3) throw new Error("Pass one compiled distribution");
const manifest = hash(await at("notification-conformance", "manifest.json"));
const index = JSON.parse(await at("notification-cases", "case-index.json"));
const root = (await at("notification-cases", "index.html")).toString("utf8");
if (index.schema !== "notification-case-index.v1" || index.synthetic !== true
    || index.source_manifest_sha256 !== manifest || index.cases.length !== CASE_KEYS.length) {
  throw new Error("Unexpected notification case index");
}
for (const [i, key] of CASE_KEYS.entries()) {
  const item = index.cases[i];
  const [policy, trial] = key.split("/");
  const [raw, html] = await Promise.all([
    at("notification-cases", key, "observation.json"),
    at("notification-cases", key, "index.html"),
  ]);
  const obs = JSON.parse(raw);
  if (item.case !== key || item.sha256 !== hash(raw) || item.bytes !== raw.length
      || obs.policy !== policy || obs.trial !== trial || obs.synthetic !== true
      || obs.source_manifest_sha256 !== manifest || obs.traces_equal !== item.equal
      || JSON.stringify(obs.complete_worlds) !== JSON.stringify(item.done)
      || !root.includes(`./${key}/"`) || !html.includes(`data-case="${key}"`)
      || !html.includes('href="./observation.json"')) {
    throw new Error("Case evidence, index or page does not match: " + key);
  }
}
console.log(`Checked ${CASE_KEYS.length} named cases, artifacts and routes`);
