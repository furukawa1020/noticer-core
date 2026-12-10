import { createHash, webcrypto } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { caseCatalog } from "../src/scripts/notification-case-catalog.mjs";
import { CASE_KEYS } from "../src/scripts/notification-case-key.mjs";
import { matchCase } from "../src/scripts/notification-case-evidence.mjs";
import { loadReview } from "../src/scripts/notification-review-model.mjs";

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const encode = (data) => JSON.stringify(data, null, 2) + "\n";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const evidence = resolve(dist, "notification-conformance");
const directory = new URL("../src/data/notification-cases/", import.meta.url);
const descriptions = caseCatalog(await Promise.all(CASE_KEYS.map(async (key) => {
  const name = key.replace("/", "--") + ".json";
  return JSON.parse(await readFile(new URL(name, directory), "utf8"));
})));
const local = async (url) => new Response(await readFile(fileURLToPath(url)));
const review = await loadReview(pathToFileURL(evidence + sep), local, webcrypto.subtle);
const manifestHash = digest(await readFile(resolve(evidence, "manifest.json")));
const index = [];
for (const row of descriptions) {
  const group = review.delivery.find((record) => record.policy === row.policy);
  const pair = group?.cases.find((record) => record.trial === row.trial);
  const scoped = encode({
    source_manifest_sha256: manifestHash,
    ...matchCase(row, pair),
  });
  const target = resolve(dist, "notification-cases", row.key);
  await mkdir(target, { recursive: true });
  await writeFile(resolve(target, "observation.json"), scoped, "utf8");
  index.push({
    case: row.key, sha256: digest(scoped), bytes: Buffer.byteLength(scoped),
    equal: row.equal, done: row.done,
  });
}
await writeFile(resolve(dist, "notification-cases", "case-index.json"), encode({
  schema: "notification-case-index.v1", synthetic: true, source_manifest_sha256: manifestHash,
  cases: index,
}), "utf8");
