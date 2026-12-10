import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { PAIR_REVIEWS, TRIALS } from "../src/scripts/notification-pair-key.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const dist = resolve(process.argv[2]);
const pairRoot = resolve(dist, "notification-pairs");
const index = await readFile(resolve(dist, "notification-cases", "case-index.json"));
const source = JSON.parse(index.toString("utf8")).cases;
const output = JSON.parse(await readFile(resolve(pairRoot, "paired-report.json"), "utf8"));
assert.equal(output.schema, "notification-paired-report.v1");
assert.equal(output.synthetic, true);
assert.equal(output.source_case_index_sha256, createHash("sha256").update(index).digest("hex"));
assert.equal(output.entries.length, PAIR_REVIEWS.length);
const list = await readFile(resolve(pairRoot, "index.html"), "utf8");
assert.ok(list.includes('href="./paired-report.json"'));
const qualified = (policy, criterion) => new Set(source.filter((row) => {
  if (row.case.split("/")[0] !== policy) return false;
  const complete = row.done.every((value) => value === true);
  if (criterion === "joint-pass") return complete && row.equal === true;
  return criterion === "both-on-time" ? complete : row.equal === true;
}).map((row) => row.case.split("/")[1]));
for (const [position, { pair, left, right, criterion, key }] of PAIR_REVIEWS.entries()) {
  const a = qualified(left, criterion);
  const b = qualified(right, criterion);
  const onlyA = TRIALS.filter((trial) => a.has(trial) && !b.has(trial));
  const onlyB = TRIALS.filter((trial) => b.has(trial) && !a.has(trial));
  const both = a.size - onlyA.length;
  const row = output.entries[position];
  assert.deepEqual([row.key, row.pair, row.left, row.right, row.criterion], [key, pair, left, right, criterion]);
  assert.deepEqual(row.summary, {
    both, left_only: onlyA, right_only: onlyB,
    neither: TRIALS.length - both - onlyA.length - onlyB.length,
  });
  const page = await readFile(resolve(pairRoot, pair, criterion, "index.html"), "utf8");
  assert.ok(list.includes('href="./' + pair + "/" + criterion + '/"'));
  assert.ok(page.includes('data-review="' + key + '"'));
  assert.deepEqual(row.conditions, TRIALS.map((trial) => {
    const result = onlyA.includes(trial) ? "left" : onlyB.includes(trial) ? "right" : a.has(trial) ? "both" : "neither";
    assert.ok(page.includes('data-condition="' + trial + ":" + result + '"'), key + ": " + trial);
    for (const policy of [left, right]) {
      assert.ok(page.includes("/notification-cases/" + policy + "/" + trial + '/"'));
    }
    return { trial, result };
  }));
}
process.stdout.write("Audited " + PAIR_REVIEWS.length + " paired pages and their source links\n");
