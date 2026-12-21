export const LEDGER_FIELDS = Object.freeze([
  "case", "first_slot", "different", "early_missing", "late_missing",
]);

export function serializeLedger(rows) {
  const lines = rows.map((row) => LEDGER_FIELDS.map((field) => {
    const value = row[field];
    const text = Array.isArray(value) ? value.join(",") : value === null ? "" : String(value);
    if (!/^[a-z0-9/,-]*$/.test(text)) throw new Error("Noncanonical TSV cell: " + field);
    return text || "-";
  }).join("\t"));
  return [LEDGER_FIELDS.join("\t"), ...lines, ""].join("\n");
}

export function summarizeLedger(rows) {
  return {
    rows: rows.length,
    observations_equal: rows.filter(({ first_slot }) => first_slot === null).length,
    both_complete: rows.filter(({ early_missing, late_missing }) => !early_missing.length && !late_missing.length).length,
    equal_with_missing: rows.filter(({ first_slot, early_missing, late_missing }) => (
      first_slot === null && (early_missing.length > 0 || late_missing.length > 0)
    )).length,
  };
}
