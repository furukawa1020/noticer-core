import { caseKey } from "./notification-case-key.mjs";
import { publicExcerpt } from "./notification-review-export.mjs";

export function matchCase(row, pair) {
  if (!pair || pair.trial !== row.trial || pair.equal !== row.equal
      || !row.done.every((value, i) => value === pair.done[i])
      || row.differences !== pair.differences.filter((item) => item !== null).length) {
    throw new Error("Case expectation differs from raw observations: " + caseKey(row.policy, row.trial));
  }
  return JSON.parse(publicExcerpt(row.policy, pair));
}
