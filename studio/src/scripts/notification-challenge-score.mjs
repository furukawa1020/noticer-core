import { VERDICTS } from "./notification-challenge-rounds.mjs";

export function chooseOnce(guesses, round, verdict) {
  if (!VERDICTS.includes(verdict) || guesses.has(round.case)) return false;
  guesses.set(round.case, verdict === round.answer);
  return true;
}

export function currentScore(guesses) {
  return { answered: guesses.size, correct: [...guesses.values()].filter(Boolean).length };
}

export function challengeByKey(pack, playback) {
  if (pack?.schema !== "notification-challenge.v1" || pack.synthetic !== true
      || !Array.isArray(pack.rounds) || pack.rounds.length !== playback.length) throw new Error("Invalid challenge");
  const sources = new Map(playback.map((row) => [row.case, row]));
  const rounds = pack.rounds.map((round) => {
    const source = sources.get(round?.case);
    if (!source || source.mode !== round.answer || source.focus !== round.reveal
        || round.start !== Math.max(0, round.reveal - 1)) throw new Error("Invalid challenge round");
    sources.delete(round.case);
    return { round, source };
  });
  return rounds;
}
