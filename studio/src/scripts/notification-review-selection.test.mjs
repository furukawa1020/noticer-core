import assert from "node:assert/strict";
import test from "node:test";
import { selection, selectionSearch } from "./notification-review-selection.mjs";

test("a documented case round trips without propagating extra arguments", () => {
  const raw = selectionSearch("public-window", "late-pressure");
  assert.deepEqual(selection(raw + "&token=unrelated"), { policy: 4, trial: 3 });
  assert.equal(raw, "policy=public-window&case=late-pressure");
});

test("unknown cases fall back safely but cannot be written as links", () => {
  assert.deepEqual(selection("policy=unknown&case=../outside"), { policy: 0, trial: 0 });
  assert.throws(() => selectionSearch("unknown", "healthy"), /Unexpected/);
});
