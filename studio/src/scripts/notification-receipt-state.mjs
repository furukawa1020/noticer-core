import { readEvents } from "./notification-observation.mjs";

export function firstStored(value) {
  const events = readEvents(value);
  let stored = null;
  let closed = false;
  for (const [slot, status] of events) {
    if (closed) throw new Error("Attempt followed final confirmation");
    if (status === 503) continue;
    if ((status === 200 && stored === null) || (status === 201 && stored !== null)) {
      throw new Error("Response conflicts with storage history");
    }
    stored ??= slot;
    closed = status === 200 || status === 201;
  }
  return stored;
}
