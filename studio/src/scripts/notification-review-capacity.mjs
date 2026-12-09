const SLOTS = Object.freeze([[3], [4], [5], [3, 4], [3, 5], [4, 5], [3, 4, 5]]);
const same = (x, y) => Array.isArray(x) && x.length === y.length && x.every((v, i) => v === y[i]);

export function capacityReport(data) {
  if (data?.schema !== "local-notification-reservation.v1" || data.synthetic_inputs !== true
      || data.grid?.total !== 49 || !Array.isArray(data.grid.rows) || data.grid.rows.length !== 49) {
    throw new Error("Unexpected capacity grid scope");
  }
  let complete = 0;
  let deadline = 0;
  let scarce = 0;
  data.grid.rows.forEach((row, i) => {
    const a = SLOTS[Math.floor(i / SLOTS.length)];
    const b = SLOTS[i % SLOTS.length];
    if (!same(row?.primary, a) || !same(row?.secondary, b)) throw new Error("Incomplete grid");
    const optimal = new Set([...a, ...b]).size >= 2 ? 2 : 1;
    const allowed = optimal === 2 ? [1, 2] : [1];
    if (row.optimum !== optimal || !allowed.includes(row.deadline_first)
        || !allowed.includes(row.scarce_first)) {
      throw new Error("Impossible capacity count");
    }
    complete += Number(optimal === 2);
    deadline += Number(row.deadline_first === optimal);
    scarce += Number(row.scarce_first === optimal);
  });
  if (data.grid.certified_complete !== complete || data.grid.deadline_first_matches !== deadline
      || data.grid.scarce_first_matches !== scarce) throw new Error("Capacity totals disagree");
  return { total: 49, complete, deadline, scarce };
}
