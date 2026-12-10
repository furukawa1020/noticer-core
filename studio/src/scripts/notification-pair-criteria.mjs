export const CRITERION_LABELS = Object.freeze({
  "observation-agreement": "Equal observations",
  "both-on-time": "On time in both worlds",
  "joint-pass": "Equal observations and on time",
});

export const RESULT_LABELS = Object.freeze({
  both: "Both pass",
  left: "Left only",
  right: "Right only",
  neither: "Neither passes",
});

export function passes(criterion, row) {
  const completion = row.done[0] && row.done[1];
  switch (criterion) {
    case "observation-agreement": return row.equal;
    case "both-on-time": return completion;
    case "joint-pass": return row.equal && completion;
    default: throw new Error("Unknown notification comparison criterion");
  }
}
