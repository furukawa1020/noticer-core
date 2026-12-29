import assert from "node:assert/strict";
import { test } from "node:test";
import { atlasMetrics } from "./notification-policy-atlas-metrics.mjs";
import { AXES, dominates, frontier } from "./notification-policy-atlas-frontier.mjs";

test("events count observations, and a missing receipt has no full delivery slot", () => {
  const row = {
    case: "demo/trial", mode: "missing", worlds: [
      [{ delivered: 0, events: [[0, 201]] }, { delivered: null, events: [[1, 503], [2, 503]] }],
      [{ delivered: 3, events: [[3, 201]] }, { delivered: 4, events: [[4, 201]] }],
    ],
  };
  assert.deepEqual(atlasMetrics(row), { case: row.case, same: true, saved: 3, events: 5, finish: null });
  row.worlds[0][1].delivered = 2;
  assert.equal(atlasMetrics(row).finish, 4);
});

test("axis choices change the frontier, and ties do not eliminate a policy", () => {
  const a = { case: "a/fault", same: false, saved: 4, events: 4, finish: 3 };
  const b = { case: "b/fault", same: true, saved: 2, events: 4, finish: null };
  const c = { ...a, case: "c/fault" };
  assert.ok(!dominates(a, b, AXES) && !dominates(b, a, AXES));
  assert.equal(frontier([a, b, c], ["saved"])[1].better, a);
  assert.equal(frontier([a, b, c], ["same"])[0].better, b);
  assert.equal(frontier([a, c], AXES)[1].better, null);
  assert.equal(frontier([a, b], ["finish"])[1].better, a);
  assert.throws(() => frontier([a, b], []));
});
