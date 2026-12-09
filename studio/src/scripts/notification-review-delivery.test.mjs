import assert from "node:assert/strict";
import test from "node:test";
import { deliveryReport, POLICIES, TRIALS } from "./notification-review-delivery.mjs";

function fixture() {
  const lanes = () => ["primary", "secondary"].map((receiver) => ({
    receiver, events: [[5, 503]], delivered: null, application_bytes: 57,
  }));
  return {
    schema: "local-notification-conformance.v1", synthetic_inputs: true,
    observation_unit: "logical-slot",
    records: POLICIES.flatMap((policy) => TRIALS.map((trial) => ({
      policy, trial, worlds: [lanes(), lanes()],
    }))),
    summary: { pairs_per_policy: 6, worlds_per_policy: 12, policies: Object.fromEntries(
      POLICIES.map((policy) => [policy, { equal_joint_pairs: 6, complete_worlds: 0 }]),
    ) },
  };
}

test("equal failed worlds are not counted as complete", () => {
  const result = deliveryReport(fixture());
  assert.equal(result[0].equals, 6);
  assert.equal(result[0].complete, 0);
});

test("claimed successful delivery cannot override the replay of a failed world", () => {
  const data = fixture();
  data.summary.policies.immediate.complete_worlds = 12;
  assert.throws(() => deliveryReport(data), /counts/);
  data.records.pop();
  assert.throws(() => deliveryReport(data), /scope/);
});
