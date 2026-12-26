import { readPlayback } from "./notification-playback-state.mjs";
import { compareMetrics } from "./notification-policy-compare-metrics.mjs";

export const POLICIES = Object.freeze(["immediate", "reserve-0", "reserve-1", "reserve-2", "public-window"]);
export const TRIALS = Object.freeze([
  "healthy", "early-unavailable", "end-unavailable", "late-pressure", "unconfirmed-store", "asymmetric-recovery",
]);

export function playbackGrid(source) {
  const rows = new Map(readPlayback(source).map((row) => [row.case, row]));
  if (rows.size !== POLICIES.length * TRIALS.length || !POLICIES.every(
    (policy) => TRIALS.every((trial) => rows.has(policy + "/" + trial)),
  )) throw new Error("Unregistered playback grid");
  return rows;
}

export function expectedPair(row, grid) {
  const [policy, trial] = row.case.split("/");
  const anchor = policy === "immediate" ? "reserve-0" : "immediate";
  const baseline = grid.get(anchor + "/" + trial);
  if (!baseline) throw new Error("Missing same-trial baseline");
  return {
    case: row.case, baseline: baseline.case, mode: row.mode, baseline_mode: baseline.mode,
    missing: compareMetrics(row).missing,
  };
}

export function compilePolicyCompare(grid, pins) {
  const rows = [...grid.values()].map((row) => expectedPair(row, grid));
  if (!Array.isArray(pins) || rows.length !== pins.length) throw new Error("Incomplete policy comparison set");
  for (const [i, row] of rows.entries()) {
    const pin = pins[i];
    if (!pin || Object.keys(pin).length !== 5
        || !Object.entries(row).every(([key, value]) => Object.hasOwn(pin, key) && pin[key] === value)) {
      throw new Error("Policy comparison disagrees with prior playback: " + row.case);
    }
  }
  return { schema: "notification-policy-compare.v1", synthetic: true, pairs: rows };
}
