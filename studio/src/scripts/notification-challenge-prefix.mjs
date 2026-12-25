export function observedPrefix(row, through, reveal = false) {
  const limit = reveal ? row.last : Math.max(0, Math.min(row.last, through));
  return row.worlds.map((world) => world.map((lane) => ({
    receiver: lane.receiver,
    events: lane.events.filter(([slot]) => slot <= limit),
    final: reveal ? (lane.delivered === null ? "Missing" : "Saved at S" + lane.delivered) : null,
  })));
}

export function evidenceLink(round) {
  const params = new URLSearchParams({ case: round.case, slot: String(round.reveal) });
  return "../notification-playback/?" + params.toString();
}
