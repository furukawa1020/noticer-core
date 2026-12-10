import { passes } from "./notification-pair-criteria.mjs";
import { CASE_KEYS } from "./notification-case-key.mjs";
import { PAIR_REVIEWS, TRIALS } from "./notification-pair-key.mjs";

export function pairedMatrix(input) {
  if (!Array.isArray(input) || input.length !== CASE_KEYS.length) throw new Error("Incomplete case grid");
  const cases = new Map();
  for (const { key, equal, done } of input) {
    if (!CASE_KEYS.includes(key) || cases.has(key) || typeof equal !== "boolean"
        || !Array.isArray(done) || done.length !== 2 || done.some((item) => typeof item !== "boolean")) {
      throw new Error("Malformed or duplicate case in paired grid");
    }
    cases.set(key, { equal, done });
  }
  return PAIR_REVIEWS.map(({ left, right, criterion, key, pair }) => {
    const summary = { both: 0, left_only: [], right_only: [], neither: 0 };
    const conditions = TRIALS.map((trial) => {
      const a = passes(criterion, cases.get(left + "/" + trial));
      const b = passes(criterion, cases.get(right + "/" + trial));
      const result = a ? (b ? "both" : "left") : (b ? "right" : "neither");
      if (result === "left" || result === "right") summary[result + "_only"].push(trial);
      else summary[result]++;
      return { trial, result };
    });
    return { left, right, criterion, key, pair, summary, conditions };
  });
}
