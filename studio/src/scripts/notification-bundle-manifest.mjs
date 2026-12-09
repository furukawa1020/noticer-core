import { FILES, hasKeys, MAX_FILE_BYTES, MAX_MANIFEST_BYTES, SCHEMA } from "./notification-bundle-contract.mjs";

export function parseManifest(raw) {
  if (!(raw instanceof Uint8Array) || raw.length > MAX_MANIFEST_BYTES) {
    throw new Error("Unexpected manifest budget");
  }
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const obj = JSON.parse(text);
  if (!hasKeys(obj, "schema", "synthetic", "files") || obj.schema !== SCHEMA
      || obj.synthetic !== true || !Array.isArray(obj.files) || obj.files.length !== FILES.length) {
    throw new Error("Unexpected evidence scope");
  }
  const files = obj.files.map((row, i) => {
    if (!hasKeys(row, "name", "role", "bytes", "sha256") || row.name !== FILES[i].name
        || row.role !== FILES[i].role || !Number.isInteger(row.bytes)
        || row.bytes < 1 || row.bytes > MAX_FILE_BYTES || typeof row.sha256 !== "string"
        || !/^[0-9a-f]{64}$/.test(row.sha256)) {
      throw new Error("Unexpected evidence entry");
    }
    return { bytes: row.bytes, name: row.name, role: row.role, sha256: row.sha256 };
  });
  if (text !== JSON.stringify({ files, schema: SCHEMA, synthetic: true }) + "\n") {
    throw new Error("Noncanonical evidence manifest");
  }
  return files;
}
