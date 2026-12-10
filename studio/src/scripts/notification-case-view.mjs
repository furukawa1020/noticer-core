import { selectionSearch } from "./notification-review-selection.mjs";

const POLICY = Object.freeze({
  immediate: "Send when ready", "reserve-0": "Deadline only", "reserve-1": "Reserve one retry slot",
  "reserve-2": "Reserve two retry slots", "public-window": "Public window",
});

const TRIAL = Object.freeze({
  healthy: "Healthy", "early-unavailable": "Unavailable early",
  "end-unavailable": "Unavailable at deadline", "late-pressure": "Late pressure",
  "unconfirmed-store": "Storage without confirmation", "asymmetric-recovery": "Asymmetric recovery",
});

export function displayCase(row) {
  return {
    title: POLICY[row.policy] + " / " + TRIAL[row.trial],
    equality: row.equal ? "Same recorded events" : "Different recorded events",
    complete: row.done.filter(Boolean).length,
    search: selectionSearch(row.policy, row.trial),
  };
}
