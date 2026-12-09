import { readEvents } from "./notification-observation.mjs";

function mass(values) {
  const map = new Map();
  for (const value of values) {
    const key = JSON.stringify(value);
    map.set(key, (map.get(key) ?? 0) + 1);
  }
  return map;
}

function distance(left, right) {
  const a = mass(left);
  const b = mass(right);
  const keys = new Set([...a.keys(), ...b.keys()]);
  let sum = 0;
  for (const key of keys) sum += Math.abs((a.get(key) ?? 0) - (b.get(key) ?? 0));
  return ["0", "1/2", "1"][sum / 2];
}

export function correlationReport(data) {
  if (data?.role !== "deliberately-constructed-control" || !Array.isArray(data.branches)
      || data.branches.length !== 2) throw new Error("Wrong calibration scope");
  const [a, b] = data.branches.map((world) => {
    if (!Array.isArray(world) || world.length !== 2) throw new Error("Missing branches");
    return world.map((branch) => {
      if (!Array.isArray(branch) || branch.length !== 2) throw new Error("Missing lanes");
      return branch.map(readEvents);
    });
  });
  const view = (i) => distance(a.map((row) => row[i]), b.map((row) => row[i]));
  const values = { primary: view(0), secondary: view(1), joint: distance(a, b) };
  for (const key of Object.keys(values)) {
    if (values[key] !== data[key + "_tv"]) throw new Error("Calibration totals disagree");
  }
  return values;
}
