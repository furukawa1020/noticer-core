import assert from "node:assert/strict";
import { test } from "node:test";
import { goalMask } from "./notification-missions-goals.mjs";
import { solveMission } from "./notification-missions-solver.mjs";

function row(policy, same, saved, events, finish) {
  return { case: policy + "/test", same, saved, events, finish };
}
const onlyBoth = [
  row("a", true, 4, 4, 3), row("b", true, 4, 4, 3), row("c", false, 4, 4, 4),
  row("d", true, 2, 4, null), row("e", false, 2, 4, null),
];

test("an incomplete policy cannot pass the deadline", () => {
  assert.equal(goalMask(onlyBoth[3], 4, 8), 5);
});

test("a common pair of failed goals gives one grouped optimal repair", () => {
  const outcome = solveMission(onlyBoth, 15, 3, 2);
  assert.equal(outcome.least, 2);
  assert.deepEqual(outcome.repairs, [{ mask: 12, cases: ["a/test", "b/test"] }]);
  assert.deepEqual(solveMission(onlyBoth, 3, 3, 2).fits.map(({ row }) => row.case), ["a/test", "b/test"]);
});

test("every equally small relaxation is preserved", () => {
  const choices = [
    row("a", true, 4, 5, 2), row("b", true, 4, 4, 4), row("c", true, 1, 5, null),
    row("d", false, 2, 7, null), row("e", false, 3, 7, null),
  ];
  assert.deepEqual(solveMission(choices, 15, 4, 3).repairs.map(({ mask }) => mask), [4, 8]);
});
