import { compilePolicyCompare, POLICIES, TRIALS } from "./notification-policy-compare-grid.mjs";
import { compareMetrics } from "./notification-policy-compare-metrics.mjs";

export function readPolicyCompare(pack, grid) {
  if (pack?.schema !== "notification-policy-compare.v1" || pack.synthetic !== true) {
    throw new Error("Invalid policy comparison");
  }
  return compilePolicyCompare(grid, pack.pairs).pairs;
}

export function pickExample(pairs, mode) {
  return pairs.find(({ case: key, mode: tag, baseline_mode, missing }) =>
    !key.startsWith("immediate/") && baseline_mode === "divergence"
    && (mode === "complete" ? tag === "equal" && missing === 0 : tag === "missing" && missing > 0));
}

export function selectComparison(grid, trial, left, right, position) {
  if (!TRIALS.includes(trial) || !POLICIES.includes(left) || !POLICIES.includes(right)) {
    throw new Error("Unregistered comparison");
  }
  const a = grid.get(left + "/" + trial), b = grid.get(right + "/" + trial);
  const last = Math.max(a.last, b.last);
  const slot = Number.isInteger(position) ? Math.min(last, Math.max(0, position)) : Math.min(a.focus, b.focus);
  return { a, b, last, slot, left: compareMetrics(a), right: compareMetrics(b) };
}

export function comparisonURL(row, slot) {
  return "../notification-playback/?" + new URLSearchParams({
    case: row.case, slot: String(Math.min(slot, row.last)),
  });
}
