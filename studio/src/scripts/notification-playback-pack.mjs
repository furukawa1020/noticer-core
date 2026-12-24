import { deepEqual } from "node:assert/strict";
import { byteDigest } from "./notification-pair-verify.mjs";
import { playbackModel } from "./notification-playback-model.mjs";

export function compilePlayback(records) {
  const models = records.map(({ key, raw, pin }) => {
    const row = playbackModel(key, JSON.parse(raw.toString("utf8")));
    deepEqual(pin, { case: key, mode: row.mode, focus: row.focus, source_sha256: byteDigest(raw) });
    return row;
  });
  return { schema: "notification-playback.v1", synthetic: true, cases: models };
}
