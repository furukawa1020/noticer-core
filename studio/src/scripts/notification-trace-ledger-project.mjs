export const RECEIVER_IDS = Object.freeze(["primary", "secondary"]);

function firstSlot(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const left = a[i];
    const right = b[i];
    if (!left) return right[0];
    if (!right) return left[0];
    if (left[0] !== right[0] || left[1] !== right[1]) return Math.min(left[0], right[0]);
  }
  return null;
}

function readLanes(world) {
  if (!Array.isArray(world) || world.length !== RECEIVER_IDS.length) throw new Error("Invalid observation world");
  return world.map((lane, i) => {
    if (!lane || lane.receiver !== RECEIVER_IDS[i] || !Array.isArray(lane.events)
        || lane.events.some((event) => !Array.isArray(event) || event.length !== 2
          || !Number.isSafeInteger(event[0]) || event[0] < 0 || !Number.isSafeInteger(event[1]))) {
      throw new Error("Invalid observation lane");
    }
    const saved = lane.events.find((event) => event[1] !== 503)?.[0] ?? null;
    if (saved !== lane.delivered) throw new Error("Inconsistent delivery receipt");
    return { name: lane.receiver, events: lane.events, saved };
  });
}

export function projectTraceCase(key, raw) {
  if (!raw || raw.schema !== "notification-observation-excerpt.v1" || raw.synthetic !== true
      || raw.observation_unit !== "logical-slot" || raw.policy + "/" + raw.trial !== key
      || !Array.isArray(raw.worlds) || raw.worlds.length !== 2) {
    throw new Error("Unexpected source case: " + key);
  }
  const [a, b] = raw.worlds.map(readLanes);
  const result = { case: key, first_slot: null, different: [], early_missing: [], late_missing: [] };
  for (const [i, left] of a.entries()) {
    const right = b[i];
    if (left.saved === null) result.early_missing.push(left.name);
    if (right.saved === null) result.late_missing.push(left.name);
    const candidate = firstSlot(left.events, right.events);
    if (candidate !== null) {
      result.different.push(left.name);
      if (result.first_slot === null || candidate < result.first_slot) result.first_slot = candidate;
    }
  }
  if (raw.traces_equal !== (result.different.length === 0) || !Array.isArray(raw.complete_worlds)
      || raw.complete_worlds.length !== 2 || raw.complete_worlds[0] !== (result.early_missing.length === 0)
      || raw.complete_worlds[1] !== (result.late_missing.length === 0)) {
    throw new Error("Source flags disagree with its receipt events: " + key);
  }
  return result;
}
