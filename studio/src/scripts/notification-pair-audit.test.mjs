import assert from "node:assert/strict";
import { test } from "node:test";
import { CASE_KEYS } from "./notification-case-key.mjs";
import { auditPairedRelease } from "./notification-pair-audit.mjs";
import { extractCaseIndex } from "./notification-pair-contract.mjs";
import { pairedMatrix } from "./notification-pair-matrix.mjs";
import { byteDigest, preparePairVerifier } from "./notification-pair-verify.mjs";

const encode = (value) => Buffer.from(JSON.stringify(value), "utf8");
const source = {
  schema: "notification-case-index.v1", synthetic: true, source_manifest_sha256: "0".repeat(64),
  cases: CASE_KEYS.map((key) => ({
    case: key, sha256: "e".repeat(64), bytes: 1,
    equal: key.startsWith("reserve-0/"), done: [true, key.startsWith("immediate/")],
  })),
};
const bytes = encode(source);
const report = {
  schema: "notification-paired-report.v1", synthetic: true, source_case_index_sha256: byteDigest(bytes),
  entries: pairedMatrix(extractCaseIndex(source)),
};

test("canonical report is accepted only for the exact bytes of its case index", () => {
  assert.equal(preparePairVerifier(bytes)(encode(report)), "verified");
  const sameValue = Buffer.concat([bytes, Buffer.from("\n")]);
  assert.equal(preparePairVerifier(sameValue)(encode(report)), "source-digest");
});

test("a plausible aggregate does not substitute for individual condition results", () => {
  const changed = structuredClone(report);
  changed.entries[0].conditions.reverse();
  assert.equal(preparePairVerifier(bytes)(encode(changed)), "entry-conditions");
});

test("audit cannot certify an incomplete register or invalid source", () => {
  assert.throws(() => auditPairedRelease(bytes, encode(report), []), /Incomplete/);
  const changed = structuredClone(source);
  changed.cases[1] = changed.cases[0];
  assert.throws(() => preparePairVerifier(encode(changed)), /not complete/);
});
