import { readPlayback } from "./notification-playback-state.mjs";
import { evidenceLink, observedPrefix } from "./notification-challenge-prefix.mjs";
import { challengeByKey, chooseOnce, currentScore } from "./notification-challenge-score.mjs";

const labels = {
  divergence: "Observations diverge",
  missing: "Observations match, but a receipt is missing",
  equal: "Observations match and all receipts arrive",
};
const explanations = {
  divergence: "Compare the early and late lane events at the first differing logical slot.",
  missing: "The lane events match, but at least one lane never saved a receipt.",
  equal: "The lane events match and every receiver saved a receipt.",
};
const fetchData = async (relative) => {
  const response = await fetch(new URL(relative, document.baseURI));
  if (!response.ok) throw new Error("Challenge data not available");
  return response.json();
};

export async function mountChallenge(root) {
  const at = (id) => root.querySelector("#" + id);
  const buttons = [...root.querySelectorAll("[data-answer]")];
  const hint = at("hint"), next = at("next"), verdict = at("verdict"), evidence = at("evidence");
  const guesses = new Map();
  let deck;
  try {
    const [challenge, playback] = await Promise.all([
      fetchData(root.dataset.challenge), fetchData(root.dataset.playback),
    ]);
    deck = challengeByKey(challenge, readPlayback(playback));
  } catch {
    verdict.textContent = "The challenge is unavailable. You can still open the verified playback from the link above.";
    return;
  }
  let index = 0, through = deck[0].round.start;
  let selected;
  function node(tag, text) {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  }
  function draw() {
    const { round, source } = deck[index];
    const revealed = guesses.has(round.case);
    const { answered, correct } = currentScore(guesses);
    at("progress").textContent = "Dossier " + (index + 1) + " / " + deck.length + " | " + correct + " correct / " + answered + " answered";
    at("key").textContent = round.case;
    at("slot").textContent = revealed ? "Full record / evidence at S" + round.reveal : "Observed through S" + through;
    const body = at("lanes");
    body.replaceChildren();
    for (const [i, lanes] of observedPrefix(source, through, revealed).entries()) {
      for (const lane of lanes) {
        const row = node("tr", "");
        const heading = node("th", (i === 0 ? "Early" : "Late") + " / " + lane.receiver);
        heading.scope = "row";
        const events = lane.events.map(([slot, status]) => "S" + slot + ": " + status).join(" · ");
        row.append(heading, node("td", events || "No events shown"),
          node("td", lane.final ?? "Sealed until answer"));
        body.append(row);
      }
    }
    for (const button of buttons) {
      button.disabled = revealed;
      button.dataset.correct = String(revealed && button.dataset.answer === round.answer);
      button.dataset.wrong = String(revealed && selected === button.dataset.answer && selected !== round.answer);
    }
    hint.disabled = revealed || through >= source.last;
    next.disabled = !revealed;
    next.textContent = index + 1 === deck.length ? "Start over" : "Next dossier";
    evidence.hidden = !revealed;
    evidence.href = evidenceLink(round);
    verdict.textContent = revealed
      ? (guesses.get(round.case) ? "Correct. " : "Not this time. ") + labels[round.answer] + ". " + explanations[round.answer]
      : "Predict the full outcome, or reveal one more logical slot.";
  }
  for (const button of buttons) button.addEventListener("click", () => {
    const { round } = deck[index];
    if (chooseOnce(guesses, round, button.dataset.answer)) {
      selected = button.dataset.answer;
      draw();
      verdict.focus();
    }
  });
  hint.addEventListener("click", () => { through += 1; draw(); });
  next.addEventListener("click", () => {
    index += 1;
    if (index === deck.length) { index = 0; guesses.clear(); }
    through = deck[index].round.start;
    selected = undefined;
    draw();
    at("key").focus();
  });
  draw();
}
