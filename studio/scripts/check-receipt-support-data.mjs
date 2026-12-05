import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { findCore, inspectSupport, views } from "../src/scripts/receipt-support-demo.mjs";

const data = JSON.parse(await readFile(process.argv[2], "utf8"));
assert.equal(data.empirical, false);
assert.equal(data.results.length, 40);
assert.equal(data.trace_example.first_divergent_slot, 1);
assert.deepEqual(data.trace_example.left_prefix, [[0, "shadow", "b2"], [1, "shadow", "b0"]]);
assert.deepEqual(data.trace_example.right_prefix, [[0, "shadow", "b2"], [1, "shadow", "b1"]]);
for (const view of views) {
  const row = data.results.find((r) => r.fixture === "eight-3" && r.view === view && !r.failure);
  assert.equal(row.status, "verified");
  assert.equal(row.rows.length, 255);
  assert.equal(row.minimum_size, view === "visible" ? 4 : 2);
  assert.equal(row.minimal_cores.length, view === "visible" ? 16 : 24);
  assert.ok(row.minimal_cores.some((c) =>
    c.join(",") === inspectSupport(findCore(view), view).selected.join(",")));
  const masks = new Set();
  for (const observed of row.rows) {
    const mask = observed.indices.reduce((acc, i) => acc | (1 << i), 0);
    masks.add(mask);
    const displayed = inspectSupport(mask, view);
    assert.deepEqual(displayed.selected, observed.indices);
    assert.deepEqual(displayed.types, observed.types);
    assert.equal(displayed.value, observed.value);
  }
  assert.equal(masks.size, 255);
}
