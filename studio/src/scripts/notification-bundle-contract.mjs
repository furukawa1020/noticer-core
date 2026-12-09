export const SCHEMA = "notification-public-evidence.v1";
export const MAX_FILE_BYTES = 256000;
export const MAX_MANIFEST_BYTES = 4096;
export const FILES = Object.freeze([
  Object.freeze({ name: "report.json", role: "delivery-comparison" }),
  Object.freeze({ name: "shared.json", role: "shared-reservations" }),
  Object.freeze({ name: "correlation.json", role: "synthetic-correlation-control" }),
]);

export function hasKeys(data, ...keys) {
  return !!data && typeof data === "object" && !Array.isArray(data)
    && Object.keys(data).length === keys.length && keys.every((k) => Object.hasOwn(data, k));
}
