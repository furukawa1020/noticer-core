import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { firstStored } from "../src/scripts/notification-receipt-state.mjs";
import { deliveryReport } from "../src/scripts/notification-review-delivery.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled distribution");
const at = (file) => readFile(resolve(process.argv[2], file), "utf8");
const [index, review, raw] = await Promise.all([
  at("notification-evidence/index.html"),
  at("notification-review/index.html"),
  at("notification-conformance/report.json"),
]);
if (!index.includes('notification-review/"') || !review.includes('notification-conformance/"')) {
  throw new Error("Missing links among the built review and evidence pages");
}
const reports = deliveryReport(JSON.parse(raw));
for (const entry of reports) for (const pair of entry.cases) {
  for (const world of pair.worlds) for (const lane of world) {
    if (firstStored(lane.events) !== lane.delivered) throw new Error("Stored-delivery mismatch");
  }
}
console.log("Notification review links and receipt transitions match");
