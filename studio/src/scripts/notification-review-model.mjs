import { loadEvidence } from "./notification-bundle-verify.mjs";
import { capacityReport } from "./notification-review-capacity.mjs";
import { correlationReport } from "./notification-review-correlation.mjs";
import { deliveryReport } from "./notification-review-delivery.mjs";

export async function loadReview(base, fetcher, subtle) {
  const [delivery, shared, calibration] = await loadEvidence(base, fetcher, subtle);
  return {
    files: [delivery, shared, calibration].map(({ name, role, bytes }) => ({ name, role, bytes })),
    delivery: deliveryReport(delivery.data),
    capacity: capacityReport(shared.data),
    calibration: correlationReport(calibration.data),
  };
}
