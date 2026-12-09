import assert from "node:assert/strict";
import test from "node:test";
import { firstStored } from "./notification-receipt-state.mjs";

test("HTTP 202 is first storage even if confirmation follows later", () => {
  assert.equal(firstStored([[1, 503], [2, 202], [3, 200]]), 2);
  assert.equal(firstStored([[1, 503]]), null);
});

test("evidence cannot confirm an unsaved notice or continue after confirmation", () => {
  assert.throws(() => firstStored([[1, 200]]), /conflicts/);
  assert.throws(() => firstStored([[1, 202], [2, 201]]), /conflicts/);
  assert.throws(() => firstStored([[1, 201], [2, 503]]), /followed/);
});
