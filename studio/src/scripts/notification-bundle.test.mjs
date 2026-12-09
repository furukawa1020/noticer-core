import assert from "node:assert/strict";
import { createHash, webcrypto } from "node:crypto";
import test from "node:test";
import { FILES, SCHEMA } from "./notification-bundle-contract.mjs";
import { parseManifest } from "./notification-bundle-manifest.mjs";
import { readBounded } from "./notification-bundle-read.mjs";
import { loadEvidence } from "./notification-bundle-verify.mjs";

const encode = (source) => new TextEncoder().encode(source);
const base = new URL("https://example.invalid/review/");

function fixture() {
  const files = new Map(FILES.map(({ name, role }) => [name, encode(JSON.stringify({ role }))]));
  const rows = FILES.map(({ name, role }) => ({
    bytes: files.get(name).length, name, role,
    sha256: createHash("sha256").update(files.get(name)).digest("hex"),
  }));
  files.set("manifest.json", encode(JSON.stringify({ files: rows, schema: SCHEMA, synthetic: true }) + "\n"));
  const local = async (url) => {
    const key = url.pathname.slice(base.pathname.length);
    return files.has(key) ? new Response(files.get(key)) : new Response(null, { status: 404 });
  };
  return { files, local };
}

test("fixed filenames and canonical manifest round trip", () => {
  const raw = fixture().files.get("manifest.json");
  assert.deepEqual(parseManifest(raw).map((row) => row.name), FILES.map((row) => row.name));
  const pretty = JSON.stringify(JSON.parse(new TextDecoder().decode(raw)), null, 2) + "\n";
  assert.throws(() => parseManifest(encode(pretty)), /Noncanonical/);
});

test("byte reader refuses oversized content without trusting Content-Length", async () => {
  await assert.rejects(readBounded(new Response("abc", { headers: { "Content-Length": "1" } }), 2),
    /exceeds/);
  await assert.rejects(readBounded(new Response(""), 2), /Empty/);
});

test("load refuses mutated and missing artifacts", async () => {
  const { files, local } = fixture();
  assert.equal((await loadEvidence(base, local, webcrypto.subtle)).length, 3);
  const data = files.get("report.json");
  data[2] ^= 1;
  await assert.rejects(loadEvidence(base, local, webcrypto.subtle), /changed/);
  data[2] ^= 1;
  files.delete("shared.json");
  await assert.rejects(loadEvidence(base, local, webcrypto.subtle), /unavailable/);
});
