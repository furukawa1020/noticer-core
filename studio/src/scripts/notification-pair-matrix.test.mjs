import assert from "node:assert/strict";
import { test } from "node:test";
import { CASE_KEYS } from "./notification-case-key.mjs";
import { extractCaseIndex, requirePairExpectation } from "./notification-pair-contract.mjs";
import { pairedMatrix } from "./notification-pair-matrix.mjs";
import { TRIALS } from "./notification-pair-key.mjs";

const grid = CASE_KEYS.map((key) => ({ key, equal: false, done: [false, false] }));
const byKey = (results, key) => results.find((row) => row.key === key);

test("equal totals do not imply equality on the same conditions", () => {
  const rows = structuredClone(grid);
  rows.find((row) => row.key === "immediate/" + TRIALS[0]).equal = true;
  rows.find((row) => row.key === "reserve-0/" + TRIALS[1]).equal = true;
  const review = byKey(pairedMatrix(rows), "immediate--reserve-0--observation-agreement");
  assert.deepEqual(review.summary, {
    both: 0, left_only: [TRIALS[0]], right_only: [TRIALS[1]], neither: 4,
  });
  const nominal = { left: review.left, right: review.right, criterion: review.criterion, ...review.summary };
  requirePairExpectation(nominal, review);
  assert.throws(() => requirePairExpectation({ ...nominal, right_only: [TRIALS[0]] }, review));
});

test("observation equality cannot silently stand in for delivery", () => {
  const rows = grid.map((row) => ({ ...row, equal: true }));
  const reviews = pairedMatrix(rows);
  assert.equal(reviews.length, 30);
  assert.ok(reviews.every((row) => row.summary.both === (row.criterion === "observation-agreement" ? 6 : 0)));
  assert.ok(reviews.every((row) => row.conditions.length === TRIALS.length));
});

test("reject missing, duplicated, malformed, or substituted input", () => {
  assert.throws(() => pairedMatrix(grid.slice(1)));
  assert.throws(() => pairedMatrix([...grid.slice(1), grid[1]]));
  assert.throws(() => pairedMatrix([...grid.slice(1), { ...grid[0], done: [1, true] }]));
  assert.throws(() => extractCaseIndex({
    schema: "notification-case-index.v1", synthetic: false, source_manifest_sha256: "0".repeat(64), cases: [],
  }));
});
