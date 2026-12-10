import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { extractCaseIndex, requirePairExpectation } from "../src/scripts/notification-pair-contract.mjs";
import { pairedMatrix } from "../src/scripts/notification-pair-matrix.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const source = await readFile(resolve(dist, "notification-cases", "case-index.json"));
const entries = pairedMatrix(extractCaseIndex(JSON.parse(source.toString("utf8"))));
for (const review of entries) {
  const file = new URL("../../evidence/notification-pairs/" + review.key + ".json", import.meta.url);
  requirePairExpectation(JSON.parse(await readFile(file, "utf8")), review);
}
const output = {
  schema: "notification-paired-report.v1",
  synthetic: true,
  source_case_index_sha256: createHash("sha256").update(source).digest("hex"),
  entries,
};
await writeFile(resolve(dist, "notification-pairs", "paired-report.json"), JSON.stringify(output, null, 2) + "\n");
process.stdout.write("Reconciled " + entries.length + " paired reviews\n");
