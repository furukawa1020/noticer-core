import { exactFields } from "./notification-pair-json.mjs";

export function verifyObservationPin(key, pin, entry) {
  if (!exactFields(pin, ["case", "sha256", "bytes"]) || pin.case !== key
      || pin.bytes !== entry.bytes || pin.sha256 !== entry.sha256) {
    throw new Error("Published observation does not match its registered bytes: " + key);
  }
}
