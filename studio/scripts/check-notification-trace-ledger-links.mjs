import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { byteDigest } from "../src/scripts/notification-pair-verify.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const path = resolve(process.argv[2]);
const load = (relative) => readFile(resolve(path, relative));
const [page, parent, table, metadata] = await Promise.all([
  load("notification-trace-ledger/index.html"), load("notification-capsule/index.html"),
  load("notification-trace-ledger/ledger.tsv"), load("notification-trace-ledger/manifest.json"),
]);
if (!page.includes('href="./ledger.tsv"') || !page.includes('href="./manifest.json"')
    || !parent.includes('href="../notification-trace-ledger/"')
    || JSON.parse(metadata.toString("utf8")).ledger_sha256 !== byteDigest(table)) {
  throw new Error("Trace ledger route, downloads or digest are incomplete");
}
