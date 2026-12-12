import { extractCaseIndex } from "./notification-pair-contract.mjs";
import { CASE_KEYS } from "./notification-case-key.mjs";
import { PAIR_REVIEWS, TRIALS } from "./notification-pair-key.mjs";

export function expectedFromIndex(index) {
  const rows = extractCaseIndex(index);
  if (rows.length !== CASE_KEYS.length || new Set(rows.map((row) => row.key)).size !== CASE_KEYS.length
      || rows.some(({ key, equal, done }) => !CASE_KEYS.includes(key) || typeof equal !== "boolean"
        || !Array.isArray(done) || done.length !== 2 || done.some((item) => typeof item !== "boolean"))) {
    throw new Error("Source case grid is not complete");
  }
  function qualified(policy, criterion) {
    return new Set(rows.filter(({ key, done, equal }) => {
      if (key.split("/")[0] !== policy) return false;
      const onTime = done.every((flag) => flag === true);
      return criterion === "observation-agreement" ? equal
        : criterion === "both-on-time" ? onTime : onTime && equal;
    }).map(({ key }) => key.split("/")[1]));
  }
  return PAIR_REVIEWS.map(({ key, pair, left, right, criterion }) => {
    const a = qualified(left, criterion);
    const b = qualified(right, criterion);
    const left_only = TRIALS.filter((trial) => a.has(trial) && !b.has(trial));
    const right_only = TRIALS.filter((trial) => !a.has(trial) && b.has(trial));
    const both = a.size - left_only.length;
    const neither = TRIALS.length - a.size - right_only.length;
    return {
      key, pair, left, right, criterion,
      summary: { both, left_only, right_only, neither },
      conditions: TRIALS.map((trial) => ({
        trial, result: left_only.includes(trial) ? "left" : right_only.includes(trial) ? "right"
          : a.has(trial) ? "both" : "neither",
      })),
    };
  });
}
