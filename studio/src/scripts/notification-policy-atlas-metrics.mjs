export function atlasMetrics(row) {
  const lanes = row.worlds.flat();
  const delivered = lanes.map((lane) => lane.delivered).filter((slot) => slot !== null);
  return {
    case: row.case,
    same: row.mode !== "divergence",
    saved: delivered.length,
    events: lanes.reduce((sum, lane) => sum + lane.events.length, 0),
    finish: delivered.length === lanes.length ? Math.max(...delivered) : null,
  };
}
