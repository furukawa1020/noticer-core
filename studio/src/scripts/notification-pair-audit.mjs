import { AUDIT_CASES } from "./notification-pair-audit-cases.mjs";
import { exactFields } from "./notification-pair-json.mjs";
import { byteDigest, preparePairVerifier } from "./notification-pair-verify.mjs";

export function auditPairedRelease(source, report, registered) {
  const verify = preparePairVerifier(source);
  if (verify(report) !== "verified") throw new Error("Canonical paired release failed verification");
  const ids = Object.keys(AUDIT_CASES);
  if (registered.length !== ids.length) throw new Error("Incomplete release-audit register");
  const results = ids.map((id, index) => {
    const record = registered[index];
    if (!exactFields(record, ["id", "expected"]) || record.id !== id
        || typeof record.expected !== "string" || record.expected === "verified") {
      throw new Error("Invalid registered release-audit case: " + id);
    }
    const output = verify(AUDIT_CASES[id](JSON.parse(report.toString("utf8"))));
    if (output !== record.expected) throw new Error("Unexpected release-audit result: " + id + ": " + output);
    return { id, rejection: output };
  });
  return {
    schema: "notification-pair-release-audit.v1", synthetic: true,
    report_sha256: byteDigest(report), canonical: "verified", rejections: results,
  };
}
