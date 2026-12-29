export const AXES = Object.freeze(["same", "saved", "events", "finish"]);

function value(row, axis) {
  if (axis === "same") return Number(row.same);
  if (axis === "saved") return row.saved;
  if (axis === "events") return -row.events;
  return row.finish === null ? -Infinity : -row.finish;
}

export function dominates(left, right, axes) {
  return axes.every((axis) => value(left, axis) >= value(right, axis))
    && axes.some((axis) => value(left, axis) > value(right, axis));
}

export function frontier(rows, axes) {
  if (!Array.isArray(axes) || axes.length === 0 || axes.some((axis) => !AXES.includes(axis))) {
    throw new Error("Select at least one registered axis");
  }
  return rows.map((row) => ({
    row, better: rows.find((other) => other.case !== row.case && dominates(other, row, axes)) ?? null,
  }));
}
