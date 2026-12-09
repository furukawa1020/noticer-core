import { MAX_MANIFEST_BYTES } from "./notification-bundle-contract.mjs";
import { parseManifest } from "./notification-bundle-manifest.mjs";
import { readBounded } from "./notification-bundle-read.mjs";

export async function loadEvidence(base, fetcher = fetch, subtle = globalThis.crypto?.subtle) {
  if (!subtle) throw new Error("Digest checks are unavailable in this browser");
  const request = (name) => fetcher(new URL(name, base), { cache: "no-cache", redirect: "error" });
  const rows = parseManifest(await readBounded(await request("manifest.json"), MAX_MANIFEST_BYTES));
  const checked = await Promise.all(rows.map(async (row) => {
    const raw = await readBounded(await request(row.name), row.bytes);
    const hash = new Uint8Array(await subtle.digest("SHA-256", raw));
    const hex = [...hash].map((v) => v.toString(16).padStart(2, "0")).join("");
    if (raw.length !== row.bytes || hex !== row.sha256) throw new Error("Evidence bytes changed");
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw));
    return { ...row, data };
  }));
  return checked;
}
