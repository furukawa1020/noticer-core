import { CASE_KEYS } from "./notification-case-key.mjs";

const fixed = {
  manifest: "notification-conformance/manifest.json",
  report: "notification-conformance/report.json",
  shared: "notification-conformance/shared.json",
  correlation: "notification-conformance/correlation.json",
  "case-index": "notification-cases/case-index.json",
  "paired-report": "notification-pairs/paired-report.json",
  "pair-audit": "notification-pair-validation/audit.json",
};

export const capsulePaths = Object.freeze(Object.entries({
  ...fixed,
  ...Object.fromEntries(CASE_KEYS.map((key) => [
    "observation/" + key, "notification-cases/" + key + "/observation.json",
  ])),
}));
