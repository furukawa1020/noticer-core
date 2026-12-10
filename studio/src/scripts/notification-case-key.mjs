import { POLICIES, TRIALS } from "./notification-review-delivery.mjs";

export function caseKey(policy, trial) {
  if (!POLICIES.includes(policy) || !TRIALS.includes(trial)) {
    throw new Error("Unknown registered notification case");
  }
  return policy + "/" + trial;
}

export const CASE_KEYS = Object.freeze(POLICIES.flatMap(
  (policy) => TRIALS.map((trial) => caseKey(policy, trial)),
));
