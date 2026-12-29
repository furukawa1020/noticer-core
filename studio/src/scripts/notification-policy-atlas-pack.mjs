import { atlasMetrics } from "./notification-policy-atlas-metrics.mjs";

export function compileAtlas(grid, pins) {
  const rows = [...grid.values()].map(atlasMetrics);
  if (!Array.isArray(pins) || rows.length !== 30 || pins.length !== rows.length) {
    throw new Error("Incomplete policy atlas");
  }
  for (const [i, row] of rows.entries()) {
    const pin = pins[i];
    if (!pin || Object.keys(pin).length !== 5
        || !Object.entries(row).every(([key, value]) => Object.hasOwn(pin, key) && pin[key] === value)) {
      throw new Error("Atlas disagrees with original replay: " + row.case);
    }
  }
  return { schema: "notification-policy-atlas.v1", synthetic: true, records: rows };
}

export function readAtlas(pack, grid) {
  if (pack?.schema !== "notification-policy-atlas.v1" || pack.synthetic !== true) {
    throw new Error("Invalid atlas release");
  }
  return compileAtlas(grid, pack.records).records;
}
