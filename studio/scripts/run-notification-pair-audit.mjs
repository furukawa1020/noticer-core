import { mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { auditPairedRelease } from "../src/scripts/notification-pair-audit.mjs";
import { AUDIT_CASES } from "../src/scripts/notification-pair-audit-cases.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const source = await readFile(resolve(dist, "notification-cases", "case-index.json"));
const report = await readFile(resolve(dist, "notification-pairs", "paired-report.json"));
const fixtures = new URL("../../evidence/notification-pair-audit/", import.meta.url);
const registered = await Promise.all(Object.keys(AUDIT_CASES).map(async (id) => (
  JSON.parse(await readFile(new URL(id + ".json", fixtures), "utf8"))
)));
const result = auditPairedRelease(source, report, registered);
const target = resolve(dist, "notification-pair-validation");
await mkdir(target, { recursive: true });
await writeFile(resolve(target, "audit.json"), JSON.stringify(result, null, 2) + "\n");
process.stdout.write("Accepted the canonical report and rejected " + result.rejections.length + " registered mismatches\n");
