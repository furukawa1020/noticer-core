import { hasKeys } from "./notification-bundle-contract.mjs";
import { CASE_KEYS, caseKey } from "./notification-case-key.mjs";

export function caseCatalog(input) {
  if (!Array.isArray(input) || input.length !== CASE_KEYS.length) {
    throw new Error("Expected the entire registered case grid");
  }
  const entries = new Map();
  for (const row of input) {
    if (!hasKeys(row, "policy", "trial", "equal", "done", "differences")
        || typeof row.equal !== "boolean"
        || !Array.isArray(row.done) || row.done.length !== 2
        || row.done.some((value) => typeof value !== "boolean")
        || !Number.isInteger(row.differences) || row.differences < 0 || row.differences > 2
        || row.equal !== (row.differences === 0)) {
      throw new Error("Malformed case summary");
    }
    const key = caseKey(row.policy, row.trial);
    if (entries.has(key)) throw new Error("Duplicate notification case");
    entries.set(key, { ...row, key });
  }
  return CASE_KEYS.map((key) => entries.get(key));
}
