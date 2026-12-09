import assert from "node:assert/strict";
import test from "node:test";
import { capacityReport } from "./notification-review-capacity.mjs";

function fixture() {
  const slots = [[3], [4], [5], [3, 4], [3, 5], [4, 5], [3, 4, 5]];
  const rows = slots.flatMap((primary) => slots.map((secondary) => {
    const optimum = Math.min(2, new Set([...primary, ...secondary]).size);
    return { primary, secondary, optimum, deadline_first: optimum, scarce_first: optimum };
  }));
  return {
    schema: "local-notification-reservation.v1", synthetic_inputs: true,
    grid: { total: 49, rows, certified_complete: 46, deadline_first_matches: 49, scarce_first_matches: 49 },
  };
}

test("independent union check rejects an impossible shared-capacity total", () => {
  const data = fixture();
  assert.equal(capacityReport(data).complete, 46);
  data.grid.rows[0].optimum = 2;
  assert.throws(() => capacityReport(data), /Impossible/);
});

test("duplicate mask combination cannot stand in for an untested input", () => {
  const data = fixture();
  data.grid.rows[2] = data.grid.rows[1];
  assert.throws(() => capacityReport(data), /Incomplete/);
});
