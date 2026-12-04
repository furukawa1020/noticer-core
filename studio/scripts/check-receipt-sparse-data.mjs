import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { sparseCases } from "../src/scripts/receipt-sparse-demo.mjs";

const report = JSON.parse(await readFile(process.argv[2], "utf8"));
assert.equal(report.empirical, false);
assert.equal(report.column_generation.length, 3);
for (const [position, row] of Object.values(sparseCases).entries()) {
  const measured = report.column_generation[position];
  assert.equal(measured.reveal, row.reveal);
  assert.equal(measured.status, "verified");
  assert.equal(measured.value, row.value);
  assert.equal(measured.full_columns, row.all);
  assert.equal(measured.master_peak_columns, row.active);
  assert.equal(measured.master_rounds, row.rounds);
  assert.equal(measured.batch, position === 2 ? 1 : 4);
}
assert.equal(report.history_extension.reveal, sparseCases.late.reveal);
assert.equal(report.history_extension.all_columns_status, "inconclusive");
assert.equal(report.history_extension.status, "verified");
assert.equal(report.history_extension.value, sparseCases.late.value);
assert.equal(report.history_extension.full_columns, sparseCases.late.all);
