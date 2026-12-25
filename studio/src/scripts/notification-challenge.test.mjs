import assert from "node:assert/strict";
import { test } from "node:test";
import { evidenceLink, observedPrefix } from "./notification-challenge-prefix.mjs";
import { roundFor } from "./notification-challenge-rounds.mjs";
import { challengeByKey, chooseOnce, currentScore } from "./notification-challenge-score.mjs";

const row = {
  case: "demo/fault", mode: "missing", focus: 3, last: 5,
  worlds: [[{ receiver: "primary", delivered: null, events: [[0, 503], [3, 503], [5, 503]] }]],
};
test("opening the dossier does not disclose final receipt or later events", () => {
  const round = roundFor(row);
  assert.equal(round.start, 2);
  assert.deepEqual(observedPrefix(row, round.start)[0][0].events, [[0, 503]]);
  assert.equal(observedPrefix(row, round.start)[0][0].final, null);
  assert.equal(observedPrefix(row, round.start, true)[0][0].final, "Missing");
  assert.equal(evidenceLink(round), "../notification-playback/?case=demo%2Ffault&slot=3");
});
test("each case is scored once and an unknown choice cannot score", () => {
  const round = roundFor(row);
  const guesses = new Map();
  assert.equal(chooseOnce(guesses, round, "unknown"), false);
  assert.equal(chooseOnce(guesses, round, "equal"), true);
  assert.equal(chooseOnce(guesses, round, "missing"), false);
  assert.deepEqual(currentScore(guesses), { correct: 0, answered: 1 });
});
test("the controller rejects a challenge verdict that disagrees with playback", () => {
  const pack = { schema: "notification-challenge.v1", synthetic: true, rounds: [roundFor(row)] };
  assert.equal(challengeByKey(pack, [row])[0].source, row);
  pack.rounds[0].answer = "equal";
  assert.throws(() => challengeByKey(pack, [row]));
});
