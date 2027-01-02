import { goalMask } from "./notification-missions-goals.mjs";

export function compileMissions(rows, pins) {
  if (!Array.isArray(pins) || rows.length !== 30 || pins.length !== rows.length) {
    throw new Error("Incomplete mission records");
  }
  const cases = rows.map((row, index) => {
    const expected = { case: row.case, standard: goalMask(row, 4, 3), tight: goalMask(row, 3, 2) };
    const pin = pins[index];
    if (!pin || Object.keys(pin).length !== 3
        || !Object.entries(expected).every(([key, value]) => Object.hasOwn(pin, key) && pin[key] === value)) {
      throw new Error("Mission goals disagree with the scorecard: " + row.case);
    }
    return expected;
  });
  return { schema: "notification-missions.v1", synthetic: true, cases };
}

export function readMissions(release, rows) {
  if (release?.schema !== "notification-missions.v1" || release.synthetic !== true) {
    throw new Error("Unexpected mission release");
  }
  return compileMissions(rows, release.cases).cases;
}
