export const RECEIVERS = Object.freeze(["primary", "secondary"]);

export function firstDifference(left, right) {
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    const a = left[index] ?? null;
    const b = right[index] ?? null;
    if (a?.[0] !== b?.[0] || a?.[1] !== b?.[1]) return { index, left: a, right: b };
  }
  return null;
}

export function readEvents(value) {
  if (!Array.isArray(value) || value.length > 5) throw new Error("Invalid observed events");
  let previous = 0;
  for (const entry of value) {
    if (!Array.isArray(entry) || entry.length !== 2 || !Number.isInteger(entry[0])
        || entry[0] <= previous || entry[0] > 5 || ![200, 201, 202, 503].includes(entry[1])) {
      throw new Error("Invalid observed event");
    }
    previous = entry[0];
  }
  return value;
}
