export const fullMask = 255;
export const views = Object.freeze(["visible", "joint"]);

export function inspectSupport(mask, view) {
  if (!Number.isInteger(mask) || mask < 1 || mask > fullMask || !views.includes(view)) {
    return null;
  }
  const selected = Array.from({ length: 8 }, (_, i) => i).filter((i) => mask & (1 << i));
  const types = [...new Set(selected.map((i) => i % 4))].sort();
  const tight = view === "visible" ? types.length === 4 : types.length >= 2;
  const value = tight ? (view === "visible" ? "3/4" : "0") : "1";
  return { selected, types, tight, value };
}

export function findCore(view) {
  return view === "visible" ? 15 : view === "joint" ? 3 : null;
}
