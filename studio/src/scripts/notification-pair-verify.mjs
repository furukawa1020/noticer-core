import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { expectedFromIndex } from "./notification-pair-expected.mjs";
import { decodePairReport, exactFields } from "./notification-pair-json.mjs";

export const byteDigest = (bytes) => createHash("sha256").update(bytes).digest("hex");
const identities = ["key", "pair", "left", "right", "criterion"];

export function preparePairVerifier(source) {
  const expected = expectedFromIndex(JSON.parse(source.toString("utf8")));
  const sourceHash = byteDigest(source);
  return (bytes) => {
    const decoded = decodePairReport(bytes);
    if (decoded.error) return decoded.error;
    const value = decoded.value;
    if (!exactFields(value, ["schema", "synthetic", "source_case_index_sha256", "entries"])) return "report-root";
    if (value.schema !== "notification-paired-report.v1" || value.synthetic !== true) return "report-header";
    if (value.source_case_index_sha256 !== sourceHash) return "source-digest";
    if (!Array.isArray(value.entries) || value.entries.length !== expected.length) return "entry-grid";
    for (const [index, row] of expected.entries()) {
      const actual = value.entries[index];
      if (!exactFields(actual, [...identities, "summary", "conditions"])
          || identities.some((field) => actual[field] !== row[field])) return "entry-identity";
      if (!isDeepStrictEqual(actual.summary, row.summary)) return "entry-summary";
      if (!isDeepStrictEqual(actual.conditions, row.conditions)) return "entry-conditions";
    }
    return "verified";
  };
}
