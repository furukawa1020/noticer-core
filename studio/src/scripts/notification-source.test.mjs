import assert from "node:assert/strict";
import test from "node:test";
import { loadEvidence } from "./notification-bundle-verify.mjs";

test("no network request is attempted without a digest implementation", async () => {
  let requests = 0;
  const fetcher = async () => { requests += 1; };
  await assert.rejects(loadEvidence(new URL("https://example.invalid/review/"), fetcher, null),
    /Digest/);
  assert.equal(requests, 0);
});

test("the first hard-coded manifest read disallows redirects", async () => {
  const seen = [];
  const fetcher = async (url, options) => {
    seen.push([url.pathname, options.redirect]);
    return new Response(null, { status: 404 });
  };
  await assert.rejects(loadEvidence(new URL("https://example.invalid/review/"), fetcher, {}),
    /unavailable/);
  assert.deepEqual(seen, [["/review/manifest.json", "error"]]);
});
