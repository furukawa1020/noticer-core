import assert from "node:assert/strict";
import { test } from "node:test";
import { playbackModel } from "./notification-playback-model.mjs";
import { initialPosition, readPlayback, statusAt } from "./notification-playback-state.mjs";

const make = (events) => ["primary", "secondary"].map((receiver) => ({
  receiver, events, delivered: events.find((event) => event[1] !== 503)?.[0] ?? null,
}));
const obs = (a, b, equal, complete) => ({
  schema: "notification-observation-excerpt.v1", synthetic: true, observation_unit: "logical-slot",
  policy: "immediate", trial: "healthy", worlds: [make(a), make(b)], traces_equal: equal, complete_worlds: complete,
});
const key = "immediate/healthy";
test("model sends distinct modes to meaningful positions", () => {
  assert.equal(playbackModel(key, obs([[4, 201]], [[6, 201]], false, [true, true])).focus, 4);
  const failed = playbackModel(key, obs([[2, 503], [5, 503]], [[2, 503], [5, 503]], true, [false, false]));
  assert.equal(failed.mode, "missing");
  assert.equal(failed.focus, 5);
  assert.equal(statusAt(failed.worlds[0][0], 5), "503");
});
test("URL can restore a case and clamps out-of-range slots", () => {
  const row = playbackModel(key, obs([[3, 201]], [[3, 201]], true, [true, true]));
  assert.equal(initialPosition([row], "?case=immediate%2Fhealthy&slot=999").slot, 3);
  assert.equal(initialPosition([row], "?case=../else&slot=x").row, row);
  assert.throws(() => readPlayback({ schema: "notification-playback.v1", synthetic: false, cases: [] }));
});
