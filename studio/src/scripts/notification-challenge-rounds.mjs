import { readPlayback } from "./notification-playback-state.mjs";

export const VERDICTS = Object.freeze(["divergence", "missing", "equal"]);

export function roundFor(row) {
  return { case: row.case, answer: row.mode, start: Math.max(0, row.focus - 1), reveal: row.focus };
}

export function compileChallenge(playback, registered) {
  const rounds = readPlayback(playback).map(roundFor);
  if (!Array.isArray(registered) || registered.length !== rounds.length) throw new Error("Incomplete challenge");
  for (const [i, row] of rounds.entries()) {
    const pin = registered[i];
    if (!pin || Object.keys(pin).length !== 4
        || !["case", "answer", "start", "reveal"].every((key) => Object.hasOwn(pin, key) && pin[key] === row[key])) {
      throw new Error("Challenge disagrees with prior playback: " + row.case);
    }
  }
  const queues = ["missing", "divergence", "equal"].map((answer) => rounds.filter((round) => round.answer === answer));
  if (queues.some((rows) => rows.length === 0)) throw new Error("Missing challenge verdict");
  const arranged = [];
  while (queues.some((queue) => queue.length)) {
    for (const queue of queues) if (queue.length) arranged.push(queue.shift());
  }
  return { schema: "notification-challenge.v1", synthetic: true, rounds: arranged };
}
