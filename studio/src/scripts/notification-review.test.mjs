import assert from "node:assert/strict";
import test from "node:test";
import { firstDifference, readEvents } from "./notification-observation.mjs";
import { correlationReport } from "./notification-review-correlation.mjs";

test("prefix audit preserves an unmatched event on the longer side", () => {
  assert.equal(firstDifference([[1, 503]], [[1, 503]]), null);
  assert.deepEqual(firstDifference([[1, 503]], [[1, 503], [2, 201]]), {
    index: 1, left: null, right: [2, 201],
  });
  assert.throws(() => readEvents([[2, 201], [2, 200]]), /Invalid/);
});

test("calibration keeps marginals and joint separate", () => {
  const record = (a, b) => [[[a, 201]], [[b, 201]]];
  const data = {
    role: "deliberately-constructed-control",
    branches: [[record(1, 4), record(2, 5)], [record(1, 5), record(2, 4)]],
    primary_tv: "0", secondary_tv: "0", joint_tv: "1",
  };
  assert.deepEqual(correlationReport(data), { primary: "0", secondary: "0", joint: "1" });
  assert.throws(() => correlationReport({ ...data, joint_tv: "0" }), /disagree/);
});
