import { playbackGrid } from "./notification-policy-compare-grid.mjs";
import { comparisonURL } from "./notification-policy-compare-state.mjs";
import { readAtlas } from "./notification-policy-atlas-pack.mjs";
import { GOALS, MISSIONS, labelsFor } from "./notification-missions-goals.mjs";
import { readMissions } from "./notification-missions-pack.mjs";
import { solveMission } from "./notification-missions-solver.mjs";

async function fetchJson(path) {
  const response = await fetch(new URL(path, document.baseURI));
  if (!response.ok) throw new Error("Mission data unavailable");
  return response.json();
}

export async function mountMissions(root) {
  const at = (id) => root.querySelector("#" + id);
  const picker = at("mission"), status = at("status"), repairs = at("repairs");
  const toggles = [...root.querySelectorAll("[data-goal]")];
  let rows, grid;
  try {
    const [playback, atlas, missions] = await Promise.all([
      fetchJson(root.dataset.playback), fetchJson(root.dataset.atlas), fetchJson(root.dataset.missions),
    ]);
    grid = playbackGrid(playback);
    rows = readAtlas(atlas, grid);
    readMissions(missions, rows);
  } catch {
    status.textContent = "These missions could not be loaded. The original atlas is still available.";
    return;
  }
  let required = 15;
  function node(tag, text) {
    const el = document.createElement(tag);
    el.textContent = text;
    return el;
  }
  for (const mission of MISSIONS) {
    const option = node("option", mission.label);
    option.value = mission.key;
    picker.append(option);
  }
  picker.disabled = false;
  function render() {
    const mission = MISSIONS.find((item) => item.key === picker.value);
    const selection = rows.filter((row) => row.case.split("/")[1] === mission.trial);
    const result = solveMission(selection, required, mission.events, mission.deadline);
    at("brief").textContent = "Fault: " + mission.trial + " | Budget: " + mission.events + " recorded events | Deadline: S" + mission.deadline;
    status.textContent = result.fits.length ? result.fits.length + " of 5 policies meet all selected goals."
      : "No policy meets all selected goals. At least " + result.least + " goal(s) must be relaxed.";
    for (const toggle of toggles) {
      const bit = Number(toggle.dataset.goal);
      toggle.setAttribute("aria-pressed", String(Boolean(required & bit)));
      toggle.disabled = required === bit;
    }
    repairs.replaceChildren();
    for (const repair of result.repairs) {
      if ((required & ~repair.mask) === 0) {
        repairs.append(node("li", "Only dropping every selected goal admits " + repair.cases.map((id) => id.split("/")[0]).join(", ") + "."));
        continue;
      }
      const button = node("button", "Relax: " + labelsFor(repair.mask).join(" + "));
      button.type = "button";
      button.addEventListener("click", () => { required &= ~repair.mask; render(); status.focus(); });
      const item = node("li", "");
      item.append(button, node("span", " Allows " + repair.cases.map((id) => id.split("/")[0]).join(", ") + "."));
      repairs.append(item);
    }
    const body = at("results");
    body.replaceChildren();
    for (const outcome of result.outcomes) {
      const row = node("tr", "");
      row.dataset.fit = String(outcome.missing === 0);
      const key = outcome.row.case;
      const name = node("th", key.split("/")[0]);
      name.scope = "row";
      row.append(name);
      for (const { bit } of GOALS) row.append(node("td", outcome.pass & bit ? "Pass" : "Miss"));
      const link = node("a", "Replay");
      const source = grid.get(key);
      link.href = comparisonURL(source, source.focus);
      const end = node("td", "");
      end.append(link);
      row.append(end);
      body.append(row);
    }
  }
  for (const toggle of toggles) toggle.addEventListener("click", () => {
    const next = required ^ Number(toggle.dataset.goal);
    if (next) { required = next; render(); }
  });
  picker.addEventListener("change", () => { required = 15; render(); });
  render();
}
