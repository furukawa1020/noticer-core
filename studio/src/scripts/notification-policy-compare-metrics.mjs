export function compareMetrics(row) {
  const lanes = row.worlds.flat();
  const saved = lanes.filter(({ delivered }) => delivered !== null).length;
  return { same: row.mode !== "divergence", saved, missing: lanes.length - saved };
}

export function policyDelta(left, right) {
  const a = compareMetrics(left), b = compareMetrics(right);
  return {
    observation: a.same === b.same ? "unchanged" : b.same ? "now-match" : "now-differ",
    receipts: b.saved - a.saved,
  };
}

export function laneThrough(lane, slot) {
  return lane.events.filter(([at]) => at <= slot);
}
