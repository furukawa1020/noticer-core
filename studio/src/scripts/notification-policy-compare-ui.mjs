import { playbackGrid, POLICIES, TRIALS } from "./notification-policy-compare-grid.mjs";
import { laneThrough, policyDelta } from "./notification-policy-compare-metrics.mjs";
import {
  comparisonURL, pickExample, readPolicyCompare, selectComparison,
} from "./notification-policy-compare-state.mjs";

const fetchJson = async (path) => {
  const result = await fetch(new URL(path, document.baseURI));
  if (!result.ok) throw new Error("Comparison data unavailable");
  return result.json();
};

export async function mountPolicyCompare(root) {
  const at = (id) => root.querySelector("#" + id);
  const trial = at("trial"), left = at("left"), right = at("right"), cursor = at("slot");
  const status = at("verdict");
  let grid, pairs;
  try {
    const [playback, registered] = await Promise.all([
      fetchJson(root.dataset.playback), fetchJson(root.dataset.comparisons),
    ]);
    grid = playbackGrid(playback);
    pairs = readPolicyCompare(registered, grid);
  } catch {
    status.textContent = "The comparison could not be loaded. The original playback is still available.";
    return;
  }
  function node(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  function options(select, values) {
    for (const option of values) {
      const el = node("option", option);
      el.value = option;
      select.append(el);
    }
    select.disabled = false;
  }
  options(trial, TRIALS);
  options(left, POLICIES);
  options(right, POLICIES);
  function panel(id, row, metrics, slot) {
    at(id + "-name").textContent = row.case.split("/")[0];
    at(id + "-observation").textContent = metrics.same ? "Worlds match" : "Worlds differ";
    at(id + "-receipts").textContent = metrics.saved + " / 4 final receipts";
    at(id + "-source").href = comparisonURL(row, slot);
    const body = at(id + "-events");
    body.replaceChildren();
    for (const [index, lanes] of row.worlds.entries()) {
      for (const lane of lanes) {
        const tr = node("tr", "");
        const th = node("th", (index ? "Late" : "Early") + " / " + lane.receiver);
        th.scope = "row";
        const events = laneThrough(lane, slot).map(([at, code]) => "S" + at + ":" + code).join(", ");
        tr.append(th, node("td", events || "None yet"), node("td", lane.delivered === null ? "Missing" : "S" + lane.delivered));
        body.append(tr);
      }
    }
  }
  function render(position) {
    const selected = selectComparison(grid, trial.value, left.value, right.value, position);
    cursor.max = String(selected.last);
    cursor.value = String(selected.slot);
    at("slot-label").textContent = "Through slot S" + selected.slot;
    panel("a", selected.a, selected.left, selected.slot);
    panel("b", selected.b, selected.right, selected.slot);
    const change = policyDelta(selected.a, selected.b);
    const observation = {
      unchanged: "Observation outcome unchanged",
      "now-match": "Observations now match",
      "now-differ": "Observations now differ",
    }[change.observation];
    const delivery = change.receipts === 0 ? "same final receipt count"
      : Math.abs(change.receipts) + (change.receipts > 0 ? " more" : " fewer") + " final receipts on B";
    status.textContent = observation + "; " + delivery + ".";
  }
  function preset(mode) {
    const example = pickExample(pairs, mode);
    if (!example) return;
    const [policy, key] = example.case.split("/");
    trial.value = key;
    left.value = example.baseline.split("/")[0];
    right.value = policy;
    render();
  }
  for (const button of root.querySelectorAll("[data-preset]")) {
    button.disabled = false;
    button.addEventListener("click", () => preset(button.dataset.preset));
  }
  for (const control of [trial, left, right]) control.addEventListener("change", () => render());
  cursor.disabled = false;
  cursor.addEventListener("input", () => render(Number(cursor.value)));
  preset("missing");
}
