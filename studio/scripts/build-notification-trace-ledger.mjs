import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { CASE_KEYS } from "../src/scripts/notification-case-key.mjs";
import { byteDigest } from "../src/scripts/notification-pair-verify.mjs";
import { projectTraceCase } from "../src/scripts/notification-trace-ledger-project.mjs";
import { requireTraceExpectations } from "../src/scripts/notification-trace-ledger-contract.mjs";
import { serializeLedger, summarizeLedger } from "../src/scripts/notification-trace-ledger-encode.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const root = resolve(process.argv[2]);
const registry = new URL("../../evidence/notification-trace-ledger/", import.meta.url);
const rows = await Promise.all(CASE_KEYS.map(async (key) => projectTraceCase(key, JSON.parse(
  await readFile(resolve(root, "notification-cases", key, "observation.json"), "utf8"),
))));
const expectations = await Promise.all(CASE_KEYS.map(async (key) => JSON.parse(await readFile(
  new URL(key.replace("/", "--") + ".json", registry), "utf8",
))));
requireTraceExpectations(rows, expectations);
const capsule = await readFile(resolve(root, "notification-capsule", "capsule.json"));
const tsv = serializeLedger(rows);
const manifest = {
  schema: "notification-trace-ledger.v1", synthetic: true,
  source_capsule_sha256: byteDigest(capsule), ledger_sha256: byteDigest(tsv), ...summarizeLedger(rows),
};
const dir = resolve(root, "notification-trace-ledger");
await mkdir(dir, { recursive: true });
await writeFile(resolve(dir, "ledger.tsv"), tsv, "utf8");
await writeFile(resolve(dir, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
process.stdout.write("Wrote " + manifest.rows + " trace rows\n");
