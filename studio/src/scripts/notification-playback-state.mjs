const KEY = /^[a-z0-9-]+\/[a-z0-9-]+$/;

export function readPlayback(value) {
  if (value?.schema !== "notification-playback.v1" || value.synthetic !== true
      || !Array.isArray(value.cases) || value.cases.length !== 30
      || new Set(value.cases.map((row) => row.case)).size !== 30) throw new Error("Invalid playback source");
  for (const row of value.cases) {
    if (!KEY.test(row.case) || !["divergence", "missing", "equal"].includes(row.mode)
        || !Number.isInteger(row.last) || row.last < 0 || row.last > 63
        || !Number.isInteger(row.focus) || row.focus < 0 || row.focus > row.last
        || !Array.isArray(row.worlds) || row.worlds.length !== 2
        || row.worlds.some((world) => !Array.isArray(world) || world.length !== 2
          || world.some((lane, i) => lane?.receiver !== ["primary", "secondary"][i]
            || (lane.delivered !== null && (!Number.isInteger(lane.delivered) || lane.delivered < 0 || lane.delivered > row.last))
            || !Array.isArray(lane.events) || lane.events.length > 64
            || lane.events.some((event) => !Array.isArray(event) || event.length !== 2
              || !Number.isInteger(event[0]) || event[0] < 0 || event[0] > row.last || !Number.isInteger(event[1]))))) {
      throw new Error("Invalid playback case");
    }
  }
  return value.cases;
}

export function clampSlot(row, slot) {
  return Number.isSafeInteger(slot) ? Math.max(0, Math.min(row.last, slot)) : row.focus;
}

export function initialPosition(cases, search) {
  const fallback = cases.find(({ mode }) => mode === "divergence") ?? cases[0];
  const params = new URLSearchParams(search);
  const row = cases.find(({ case: id }) => id === params.get("case")) ?? fallback;
  const slot = params.get("slot");
  return { row, slot: slot !== null && /^\d+$/.test(slot) ? clampSlot(row, Number(slot)) : row.focus };
}

export function statusAt(lane, slot) {
  return lane.events.filter(([at]) => at === slot).map(([, status]) => String(status)).join(", ");
}
