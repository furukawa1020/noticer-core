import { hasKeys } from "./notification-bundle-contract.mjs";
import { firstDifference, readEvents, RECEIVERS } from "./notification-observation.mjs";

export const POLICIES = Object.freeze(["immediate", "reserve-0", "reserve-1", "reserve-2", "public-window"]);
export const TRIALS = Object.freeze([
  "healthy", "early-unavailable", "end-unavailable", "late-pressure",
  "unconfirmed-store", "asymmetric-recovery",
]);

function readWorld(lanes) {
  if (!Array.isArray(lanes) || lanes.length !== RECEIVERS.length) throw new Error("Missing lanes");
  return lanes.map((lane, i) => {
    if (!hasKeys(lane, "receiver", "events", "delivered", "application_bytes")
        || lane.receiver !== RECEIVERS[i] || typeof lane.application_bytes !== "number"
        || !Number.isInteger(lane.application_bytes) || lane.application_bytes < 0
        || lane.application_bytes > 1000) {
      throw new Error("Unexpected lane");
    }
    const events = readEvents(lane.events);
    const firstSaved = events.find(([, status]) => status !== 503)?.[0] ?? null;
    if (firstSaved !== lane.delivered) throw new Error("Receipt does not match first save");
    return { events, receiver: lane.receiver, delivered: firstSaved };
  });
}

export function deliveryReport(data) {
  if (data?.schema !== "local-notification-conformance.v1" || data.synthetic_inputs !== true
      || data.observation_unit !== "logical-slot" || !Array.isArray(data.records)
      || data.records.length !== POLICIES.length * TRIALS.length
      || data.summary?.pairs_per_policy !== TRIALS.length
      || data.summary?.worlds_per_policy !== 2 * TRIALS.length) {
    throw new Error("Unexpected delivery report scope");
  }
  return POLICIES.map((policy, i) => {
    let equals = 0;
    let complete = 0;
    const cases = TRIALS.map((trial, j) => {
      const row = data.records[i * TRIALS.length + j];
      if (!hasKeys(row, "policy", "trial", "worlds") || row.policy !== policy || row.trial !== trial
          || !Array.isArray(row.worlds) || row.worlds.length !== 2) {
        throw new Error("Incomplete paired grid");
      }
      const worlds = row.worlds.map(readWorld);
      const differences = worlds[0].map((lane, index) =>
        firstDifference(lane.events, worlds[1][index].events));
      const equal = differences.every((item) => item === null);
      const done = worlds.map((lanes) => lanes.every((lane) => lane.delivered !== null));
      equals += Number(equal);
      complete += done.filter(Boolean).length;
      return { trial, worlds, differences, equal, done };
    });
    const summary = data.summary?.policies?.[policy];
    if (summary?.equal_joint_pairs !== equals || summary?.complete_worlds !== complete) {
      throw new Error("Published counts do not match observed records");
    }
    return { policy, cases, equals, complete };
  });
}
