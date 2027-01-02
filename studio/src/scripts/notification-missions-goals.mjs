export const GOALS = Object.freeze([
  { bit: 1, label: "Matching observations" },
  { bit: 2, label: "All four receipts" },
  { bit: 4, label: "Event budget" },
  { bit: 8, label: "Full delivery deadline" },
]);

export const MISSIONS = Object.freeze([
  { key: "balanced", label: "01 / Keep all four", trial: "end-unavailable", events: 4, deadline: 3 },
  { key: "deadline", label: "02 / Shave one slot", trial: "late-pressure", events: 4, deadline: 2 },
  { key: "budget", label: "03 / Three-event budget", trial: "healthy", events: 3, deadline: 3 },
  { key: "double", label: "04 / The double bind", trial: "end-unavailable", events: 3, deadline: 2 },
]);

export function goalMask(row, events, deadline) {
  return (row.same ? 1 : 0) | (row.saved === 4 ? 2 : 0) | (row.events <= events ? 4 : 0)
    | (row.saved === 4 && row.finish !== null && row.finish <= deadline ? 8 : 0);
}

export function labelsFor(mask) {
  return GOALS.filter(({ bit }) => mask & bit).map(({ label }) => label);
}
