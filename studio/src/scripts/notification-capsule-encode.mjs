import { byteDigest } from "./notification-pair-verify.mjs";

export function capsuleEntry(name, raw) {
  if (!Buffer.isBuffer(raw) || raw.length < 1 || raw.length > 128 * 1024) {
    throw new Error("Capsule entry outside the byte limit: " + name);
  }
  return { name, bytes: raw.length, sha256: byteDigest(raw), base64: raw.toString("base64") };
}

export function encodeCapsule(entries) {
  const bytes = JSON.stringify({ schema: "notification-evidence-capsule.v1", synthetic: true, entries }) + "\n";
  if (Buffer.byteLength(bytes) > 512 * 1024) throw new Error("Capsule exceeds the byte limit");
  return bytes;
}
