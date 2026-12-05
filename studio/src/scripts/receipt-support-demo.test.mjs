import assert from "node:assert/strict";
import { test } from "node:test";
import { findCore, fullMask, inspectSupport } from "./receipt-support-demo.mjs";

test("two observers give distinct core sizes on the same history set", () => {
  assert.equal(inspectSupport(fullMask, "visible").value, "3/4");
  assert.equal(inspectSupport(fullMask, "joint").value, "0");
  assert.equal(inspectSupport(findCore("visible"), "visible").selected.length, 4);
  assert.equal(inspectSupport(findCore("joint"), "joint").selected.length, 2);
});

test("duplicate blocker types do not count as additional types", () => {
  assert.deepEqual(inspectSupport(1 | 16, "joint"), {
    selected: [0, 4], types: [0], tight: false, value: "1",
  });
  assert.equal(inspectSupport(0, "visible"), null);
  assert.equal(inspectSupport(256, "visible"), null);
  assert.equal(inspectSupport(fullMask, "unexpected"), null);
});
