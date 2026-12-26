import assert from "node:assert/strict";
import { test } from "node:test";
import { expectedPair } from "./notification-policy-compare-grid.mjs";
import { compareMetrics, laneThrough, policyDelta } from "./notification-policy-compare-metrics.mjs";
import { comparisonURL, selectComparison } from "./notification-policy-compare-state.mjs";

const row = (policy, mode, delivered) => ({
  case: policy + "/healthy", mode, focus: 2, last: 3,
  worlds: [delivered.slice(0, 2), delivered.slice(2)].map((world) => world.map((slot) => ({
    delivered: slot, events: slot === null ? [[2, 503]] : [[slot, 201]],
  }))),
});
const a = row("immediate", "divergence", [1, 1, 3, 3]);
const b = row("reserve-0", "missing", [null, 2, null, 2]);
const grid = new Map([[a.case, a], [b.case, b]]);

test("matching observations can come with fewer final receipts", () => {
  assert.deepEqual(compareMetrics(b), { same: true, saved: 2, missing: 2 });
  assert.deepEqual(policyDelta(a, b), { observation: "now-match", receipts: -2 });
  assert.deepEqual(expectedPair(b, grid), {
    case: b.case, baseline: a.case, mode: "missing", baseline_mode: "divergence", missing: 2,
  });
});
test("same-condition comparison and source links share a bounded logical slot", () => {
  const selection = selectComparison(grid, "healthy", "immediate", "reserve-0", 400);
  assert.equal(selection.slot, 3);
  assert.equal(comparisonURL(b, 400), "../notification-playback/?case=reserve-0%2Fhealthy&slot=3");
  assert.deepEqual(laneThrough(b.worlds[0][0], 1), []);
  assert.throws(() => selectComparison(grid, "other", "immediate", "reserve-0", 1));
});
