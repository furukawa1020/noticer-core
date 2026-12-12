export const MAX_REPORT_BYTES = 128 * 1024;
const decoder = new TextDecoder("utf-8", { fatal: true });

export function exactFields(value, fields) {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === fields.length
    && fields.every((field) => Object.hasOwn(value, field));
}

export function decodePairReport(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength > MAX_REPORT_BYTES) {
    return { error: "report-size" };
  }
  try {
    return { value: JSON.parse(decoder.decode(bytes)) };
  } catch {
    return { error: "report-json" };
  }
}
