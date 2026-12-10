import assert from "node:assert/strict";
import test from "node:test";
import { caseCatalog } from "./notification-case-catalog.mjs";
import { matchCase } from "./notification-case-evidence.mjs";
import { CASE_KEYS, caseKey } from "./notification-case-key.mjs";

function fixtures() {
  return CASE_KEYS.map((key) => {
    const [policy, trial] = key.split("/");
    return { policy, trial, equal: true, done: [false, false], differences: 0 };
  });
}

test("the catalog canonicalizes order without dropping a failed case", () => {
  const observed = caseCatalog(fixtures().reverse());
  assert.equal(observed.length, 30);
  assert.deepEqual(observed.map((row) => row.key), CASE_KEYS);
  assert.deepEqual(observed[0].done, [false, false]);
});

test("a missing or duplicate row cannot impersonate the complete grid", () => {
  const values = fixtures();
  assert.throws(() => caseCatalog(values.slice(1)), /entire/);
  values[0] = values[1];
  assert.throws(() => caseCatalog(values), /Duplicate/);
  assert.throws(() => caseKey("../observation", "healthy"), /Unknown/);
});

test("matching observations and delivery outcomes are distinct mandatory checks", () => {
  const row = fixtures()[0];
  const pair = { trial: row.trial, equal: true, done: [false, false],
    differences: [null, null], worlds: [[], []] };
  const evidence = matchCase(row, pair);
  assert.deepEqual(evidence.complete_worlds, [false, false]);
  assert.throws(() => matchCase({ ...row, done: [true, false] }, pair), /differs/);
});
