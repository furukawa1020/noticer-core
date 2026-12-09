import { readFile } from "node:fs/promises";
import { resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { webcrypto } from "node:crypto";
import { loadReview } from "../src/scripts/notification-review-model.mjs";

if (process.argv.length !== 3) throw new Error("Pass one distribution directory");
const base = pathToFileURL(resolve(process.argv[2]) + sep);
const local = async (url) => new Response(await readFile(fileURLToPath(url)));
const data = await loadReview(base, local, webcrypto.subtle);
if (data.files.length !== 3 || data.delivery.length !== 5) {
  throw new Error("Incomplete observations");
}
console.log(JSON.stringify({
  files: data.files.length, policies: data.delivery.length, capacity: data.capacity.total,
  calibration: data.calibration,
}));
