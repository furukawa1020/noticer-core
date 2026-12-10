import { POLICIES, TRIALS } from "./notification-review-delivery.mjs";

export { TRIALS };
export const CRITERIA = Object.freeze(["observation-agreement", "both-on-time", "joint-pass"]);
export const PAIRS = Object.freeze(POLICIES.flatMap((left, index) => (
  POLICIES.slice(index + 1).map((right) => Object.freeze({ left, right, pair: left + "--" + right }))
)));
export const PAIR_REVIEWS = Object.freeze(PAIRS.flatMap((pair) => (
  CRITERIA.map((criterion) => Object.freeze({ ...pair, criterion, key: pair.pair + "--" + criterion }))
)));
