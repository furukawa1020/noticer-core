import { playbackGrid, TRIALS } from "./notification-policy-compare-grid.mjs";
import { comparisonURL } from "./notification-policy-compare-state.mjs";
import { AXES, frontier } from "./notification-policy-atlas-frontier.mjs";
import { readAtlas } from "./notification-policy-atlas-pack.mjs";

const fetchJson = async (path) => {
  const result = await fetch(new URL(path, document.baseURI));
  if (!result.ok) throw new Error("Atlas data unavailable");
  return result.json();
};

export async function mountPolicyAtlas(root) {
  const at = (id) => root.querySelector("#" + id);
  const trial = at("trial"), cards = at("cards"), status = at("status");
  const axes = new Set(AXES);
  const buttons = [...root.querySelectorAll("[data-axis]")];
  let rows, grid;
  try {
    const [playback, atlas] = await Promise.all([fetchJson(root.dataset.playback), fetchJson(root.dataset.atlas)]);
    grid = playbackGrid(playback);
    rows = readAtlas(atlas, grid);
  } catch {
    status.textContent = "The atlas could not be loaded. The original replay is still available.";
    return;
  }
  function node(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  for (const fault of TRIALS) {
    const option = node("option", fault);
    option.value = fault;
    trial.append(option);
  }
  trial.value = "end-unavailable";
  trial.disabled = false;
  function render() {
    const cardsForTrial = frontier(rows.filter((row) => row.case.split("/")[1] === trial.value), [...axes]);
    const remaining = cardsForTrial.filter(({ better }) => better === null).length;
    status.textContent = remaining + " of " + cardsForTrial.length + " policies are not beaten on the selected axes.";
    for (const button of buttons) {
      const set = axes.has(button.dataset.axis);
      button.setAttribute("aria-pressed", String(set));
      button.disabled = set && axes.size === 1;
    }
    cards.replaceChildren();
    for (const { row, better } of cardsForTrial) {
      const card = node("article", "");
      card.dataset.frontier = String(better === null);
      const name = row.case.split("/")[0];
      card.append(node("h2", name), node("p", better === null ? "On the selected frontier"
        : "Beaten on these axes by " + better.case.split("/")[0]));
      const metrics = node("dl", "");
      for (const [label, value] of [
        ["Early vs late observations", row.same ? "Match" : "Differ"],
        ["Final receipts", row.saved + " / 4"],
        ["Recorded events", String(row.events)],
        ["Full delivery slot", row.finish === null ? "Not reached" : "S" + row.finish],
      ]) metrics.append(node("dt", label), node("dd", value));
      const source = grid.get(row.case);
      const replay = node("a", "Open original replay");
      replay.href = comparisonURL(source, source.focus);
      card.append(metrics, replay);
      cards.append(card);
    }
  }
  for (const button of buttons) button.addEventListener("click", () => {
    const value = button.dataset.axis;
    if (axes.has(value)) {
      if (axes.size === 1) return;
      axes.delete(value);
    } else axes.add(value);
    render();
  });
  trial.addEventListener("change", render);
  render();
}
