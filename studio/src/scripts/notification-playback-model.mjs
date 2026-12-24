import { projectTraceCase } from "./notification-trace-ledger-project.mjs";

export function playbackModel(key, observation) {
  const summary = projectTraceCase(key, observation);
  const worlds = observation.worlds.map((world) => world.map(({ receiver, events, delivered }) => (
    { receiver, events, delivered }
  )));
  const lanes = worlds.flat();
  const allSlots = lanes.flatMap(({ events }) => events.map(([slot]) => slot));
  const missedSlots = lanes.filter(({ delivered }) => delivered === null)
    .flatMap(({ events }) => events.map(([slot]) => slot));
  const hasMissing = summary.early_missing.length > 0 || summary.late_missing.length > 0;
  const mode = summary.first_slot !== null ? "divergence" : hasMissing ? "missing" : "equal";
  const focus = summary.first_slot ?? (hasMissing
    ? Math.max(0, ...missedSlots) : (allSlots.length ? Math.min(...allSlots) : 0));
  const last = Math.max(focus, ...allSlots, 0);
  if (last > 63) throw new Error("Playback horizon exceeds bound");
  return { case: key, mode, focus, last, worlds };
}
