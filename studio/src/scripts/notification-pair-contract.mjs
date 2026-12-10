import { hasKeys } from "./notification-bundle-contract.mjs";

const hash = /^[a-f0-9]{64}$/;

export function extractCaseIndex(index) {
  if (!hasKeys(index, "schema", "synthetic", "source_manifest_sha256", "cases")
      || index.schema !== "notification-case-index.v1" || index.synthetic !== true
      || typeof index.source_manifest_sha256 !== "string" || !hash.test(index.source_manifest_sha256)
      || !Array.isArray(index.cases)) throw new Error("Invalid paired comparison source index");
  return index.cases.map((entry) => {
    if (!hasKeys(entry, "case", "sha256", "bytes", "equal", "done")
        || typeof entry.sha256 !== "string" || !hash.test(entry.sha256)
        || !Number.isSafeInteger(entry.bytes) || entry.bytes < 1) throw new Error("Invalid case index entry");
    return { key: entry.case, equal: entry.equal, done: entry.done };
  });
}

const same = (left, right) => Array.isArray(left)
  && left.length === right.length && left.every((item, index) => item === right[index]);

export function requirePairExpectation(record, review) {
  if (!hasKeys(record, "left", "right", "criterion", "both", "left_only", "right_only", "neither")
      || record.left !== review.left || record.right !== review.right || record.criterion !== review.criterion
      || record.both !== review.summary.both || record.neither !== review.summary.neither
      || !same(record.left_only, review.summary.left_only) || !same(record.right_only, review.summary.right_only)) {
    throw new Error("Paired expectation differs from case index: " + review.key);
  }
}
