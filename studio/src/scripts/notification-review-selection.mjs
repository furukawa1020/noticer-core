import { POLICIES, TRIALS } from "./notification-review-delivery.mjs";

export function selection(search) {
  const params = new URLSearchParams(search);
  const policy = POLICIES.indexOf(params.get("policy"));
  const trial = TRIALS.indexOf(params.get("case"));
  return { policy: Math.max(0, policy), trial: Math.max(0, trial) };
}

export function selectionSearch(policy, trial) {
  if (!POLICIES.includes(policy) || !TRIALS.includes(trial)) {
    throw new Error("Unexpected public case");
  }
  return new URLSearchParams({ policy, case: trial }).toString();
}
