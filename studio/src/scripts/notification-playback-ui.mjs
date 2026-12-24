import { clampSlot, initialPosition, readPlayback, statusAt } from "./notification-playback-state.mjs";

export async function mountPlayback(root) {
  const at = (id) => root.querySelector("#" + id);
  const select = at("case"), range = at("slot"), play = at("play"), focus = at("focus");
  const summary = at("summary"), cursor = at("cursor"), table = at("timeline");
  const link = at("original"), flag = at("flag");
  const shortcuts = [...root.querySelectorAll("[data-mode]")];
  const labels = { divergence: "DIFFERENT OBSERVATIONS", missing: "SAME OBSERVATIONS / MISSING RECEIPT", equal: "SAME OBSERVATIONS / COMPLETE" };
  let cases;
  try {
    const response = await fetch(new URL(root.dataset.playback, document.baseURI));
    if (!response.ok) throw new Error("Playback evidence is unavailable");
    cases = readPlayback(await response.json());
  } catch {
    summary.textContent = "The replay could not be loaded. You can still open the verified ledger below.";
    return;
  }
  let { row, slot } = initialPosition(cases, window.location.search);
  let timer;

  function make(tag, message) {
    const el = document.createElement(tag);
    el.textContent = message;
    return el;
  }
  const worldNames = ["Early", "Late"];
  function draw() {
    const caption = make("caption", "HTTP observations by logical slot. A dash means no event.");
    const head = make("thead", "");
    const heading = make("tr", "");
    heading.append(make("th", "World / receiver"));
    const first = Math.max(0, Math.min(slot - 3, row.last - 7));
    const slots = Array.from({ length: Math.min(row.last - first + 1, 8) }, (_, i) => first + i);
    for (const n of slots) {
      const th = make("th", "S" + n);
      th.scope = "col";
      th.dataset.current = String(n === slot);
      th.dataset.focus = String(n === row.focus);
      heading.append(th);
    }
    heading.append(make("th", "Final receipt"));
    head.append(heading);
    const body = make("tbody", "");
    row.worlds.forEach((world, w) => world.forEach((lane) => {
      const tr = make("tr", "");
      const th = make("th", worldNames[w] + " / " + lane.receiver);
      th.scope = "row";
      tr.append(th);
      for (const n of slots) {
        const td = make("td", statusAt(lane, n) || "\u2014");
        td.dataset.current = String(n === slot);
        td.dataset.focus = String(n === row.focus);
        tr.append(td);
      }
      const receipt = make("td", lane.delivered === null ? "Missing" : "Saved at S" + lane.delivered);
      if (lane.delivered === null) receipt.className = "contrast";
      tr.append(receipt);
      body.append(tr);
    }));
    table.replaceChildren(caption, head, body);
    cursor.textContent = "Slot " + slot + " / " + row.last;
    range.value = String(slot);
    at("prev").disabled = slot <= 0;
    at("next").disabled = slot >= row.last;
  }
  function stop() {
    window.clearInterval(timer);
    timer = undefined;
    play.textContent = "Play";
    play.setAttribute("aria-pressed", "false");
  }
  function show(remember = true) {
    draw();
    if (remember) {
      const url = new URL(window.location.href);
      url.searchParams.set("case", row.case);
      url.searchParams.set("slot", String(slot));
      window.history.replaceState(null, "", url);
    }
  }
  function open(selected, position) {
    stop();
    row = selected;
    slot = clampSlot(row, position);
    select.value = row.case;
    range.max = String(row.last);
    focus.textContent = "Jump to S" + row.focus;
    flag.textContent = labels[row.mode];
    summary.textContent = row.mode === "divergence" ? "First differing observation: slot " + row.focus + "."
      : row.mode === "missing" ? "The observations match, but at least one receiver never saved a receipt."
        : "The observations match and all receivers have a receipt.";
    link.href = "../notification-cases/" + row.case + "/";
    show();
  }
  for (const item of cases) {
    const option = make("option", item.case);
    option.value = item.case;
    select.append(option);
  }
  for (const button of shortcuts) {
    button.disabled = false;
    button.addEventListener("click", () => open(cases.find((item) => item.mode === button.dataset.mode)));
  }
  for (const el of [select, range, play, focus]) el.disabled = false;
  select.addEventListener("change", () => open(cases.find((item) => item.case === select.value)));
  range.addEventListener("input", () => { stop(); slot = clampSlot(row, Number(range.value)); show(); });
  for (const [id, delta] of [["prev", -1], ["next", 1]]) {
    at(id).addEventListener("click", () => { stop(); slot = clampSlot(row, slot + delta); show(); });
  }
  focus.addEventListener("click", () => { stop(); slot = row.focus; show(); });
  play.addEventListener("click", () => {
    if (timer !== undefined) { stop(); return; }
    if (slot >= row.last) { slot = 0; show(); }
    play.textContent = "Pause";
    play.setAttribute("aria-pressed", "true");
    timer = window.setInterval(() => {
      if (slot >= row.last) { stop(); return; }
      slot += 1;
      show();
      if (slot >= row.last) stop();
    }, 700);
  });
  open(row, slot);
}
