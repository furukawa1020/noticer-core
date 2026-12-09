import assert from "node:assert/strict";
import test from "node:test";
import { publicExcerpt } from "./notification-review-export.mjs";

test("an excerpt does not copy non-observation metadata", () => {
  const data = {
    trial: "healthy", equal: false, done: [true, false],
    extra: "not public",
    worlds: [[{ receiver: "primary", events: [[1, 201]], delivered: 1, debug: "not public" }], []],
  };
  const text = publicExcerpt("immediate", data);
  const row = JSON.parse(text);
  assert.equal(row.synthetic, true);
  assert.deepEqual(row.complete_worlds, [true, false]);
  assert.deepEqual(row.worlds[0][0], { receiver: "primary", events: [[1, 201]], delivered: 1 });
  assert.ok(!text.includes("not public"));
});
