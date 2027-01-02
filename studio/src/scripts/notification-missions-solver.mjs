import { goalMask, labelsFor } from "./notification-missions-goals.mjs";

export function solveMission(rows, required, events, deadline) {
  if (!Number.isInteger(required) || required < 1 || required > 15) throw new Error("Invalid required goals");
  const outcomes = rows.map((row) => {
    const pass = goalMask(row, events, deadline);
    const missing = required & ~pass;
    return { row, pass, missing, count: labelsFor(missing).length };
  });
  if (outcomes.length !== 5) throw new Error("Expected five policies for this fault");
  const fits = outcomes.filter((row) => row.missing === 0);
  const least = Math.min(...outcomes.map(({ count }) => count));
  const byMask = new Map();
  if (!fits.length) {
    for (const outcome of outcomes.filter(({ count }) => count === least)) {
      if (!byMask.has(outcome.missing)) byMask.set(outcome.missing, []);
      byMask.get(outcome.missing).push(outcome.row.case);
    }
  }
  return { outcomes, fits, least, repairs: [...byMask].map(([mask, cases]) => ({ mask, cases })) };
}
