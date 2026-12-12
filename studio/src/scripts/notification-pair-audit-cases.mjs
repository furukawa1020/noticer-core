import { MAX_REPORT_BYTES } from "./notification-pair-json.mjs";

const encode = (value) => Buffer.from(JSON.stringify(value), "utf8");
const from = (value, side) => {
  const list = value.entries.map((row) => row.summary[side]).find((item) => item.length > 1);
  if (!list) throw new Error("Canonical report lacks a side-list witness");
  return list;
};
const change = (edit) => (value) => {
  edit(value, value.entries?.[0]);
  return encode(value);
};

export const AUDIT_CASES = Object.freeze({
  "null-root": () => encode(null),
  "extra-root-field": change((v) => { v.unregistered = false; }),
  "wrong-schema": change((v) => { v.schema = "unregistered"; }),
  "wrong-evidence-type": change((v) => { v.synthetic = "true"; }),
  "digest-case": change((v) => { v.source_case_index_sha256 = "A".repeat(64); }),
  "wrong-digest": change((v) => {
    const d = v.source_case_index_sha256;
    v.source_case_index_sha256 = (d.startsWith("0") ? "1" : "0") + d.slice(1);
  }),
  "entries-not-array": change((v) => { v.entries = {}; }),
  "missing-entry": change((v) => { v.entries.pop(); }),
  "unordered-entries": change((v) => { v.entries.reverse(); }),
  "extra-entry-field": change((v, first) => { first.unregistered = true; }),
  "duplicate-entry": change((v) => { v.entries[1] = v.entries[0]; }),
  "relabel-key": change((v, first) => { first.key = v.entries[1].key; }),
  "swap-policies": change((v, first) => { [first.left, first.right] = [first.right, first.left]; }),
  "change-criterion": change((v, first) => { first.criterion = "both-on-time"; }),
  "extra-summary-field": change((v, first) => { first.summary.unregistered = true; }),
  "string-count": change((v, first) => { first.summary.both = String(first.summary.both); }),
  "wrong-both-count": change((v, first) => { first.summary.both++; }),
  "wrong-neither-count": change((v, first) => { first.summary.neither++; }),
  "omit-left-only": change((v) => { from(v, "left_only").pop(); }),
  "omit-right-only": change((v) => { from(v, "right_only").pop(); }),
  "rename-left-only": change((v) => { from(v, "left_only")[0] = "unregistered"; }),
  "rename-right-only": change((v) => { from(v, "right_only")[0] = "unregistered"; }),
  "reverse-side-list": change((v) => { from(v, "right_only").reverse(); }),
  "extra-condition-field": change((v, first) => { first.conditions[0].unregistered = true; }),
  "unknown-condition": change((v, first) => { first.conditions[0].trial = "unregistered"; }),
  "missing-condition": change((v, first) => { first.conditions.pop(); }),
  "wrong-outcome": change((v, first) => { first.conditions[0].result = "both"; }),
  "duplicate-condition": change((v, first) => { first.conditions[1] = first.conditions[0]; }),
  "empty-json": () => Buffer.alloc(0),
  "oversized-input": () => Buffer.alloc(MAX_REPORT_BYTES + 1),
});
