import { deepEqual } from "node:assert/strict";
import { CASE_KEYS } from "./notification-case-key.mjs";

export function requireTraceExpectations(rows, registered) {
  if (rows.length !== CASE_KEYS.length || registered.length !== CASE_KEYS.length) {
    throw new Error("The complete registered case grid is required");
  }
  for (const [i, id] of CASE_KEYS.entries()) {
    if (rows[i].case !== id) throw new Error("Unexpected case order");
    deepEqual(registered[i], rows[i], "Trace ledger differs from the registered case: " + id);
  }
}
