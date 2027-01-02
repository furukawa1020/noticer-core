import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const publicRoutes = Object.freeze([
  {
    file: "notification-missions/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Delivery Missions", "missions.json"],
  },
  {
    file: "notification-policy-atlas/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Policy Frontier", "atlas.json"],
  },
  {
    file: "notification-policy-compare/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Policy Switchboard", "comparisons.json"],
  },
  {
    file: "notification-challenge/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Receipt Detective", "challenge.json"],
  },
  {
    file: "notification-playback/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Not always delivered", "playback.json"],
  },
  {
    file: "notification-trace-ledger/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "First observations and missing receipts", "ledger.tsv"],
  },
  {
    file: "notification-capsule/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Offline evidence capsule", "check-notification-capsule.py"],
  },
  {
    file: "notification-pair-validation/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Paired report release checks", "audit.json"],
  },
  {
    file: "notification-pairs/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Paired outcomes", "paired-report.json"],
  },
  {
    file: "notification-cases/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "Complete comparison grid", "case-index.json"],
  },
  {
    file: "notification-review/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "First difference", "not a signature"],
  },
  {
    file: "notification-conformance/index.html",
    markers: ["SYNTHETIC INPUTS / LOCAL HTTP", "report.json", "A tied baseline is not a win"],
  },
  {
    file: "receipt-support/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Show a minimal core", "receipt-support-proof/report.json"],
  },
  {
    file: "receipt-support-proof/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "First differing receipt", "not evidence of coalition-only leakage",
      "receipt-support-proof/report.json", "receipt-support-proof/visible.json",
      "receipt-support-proof/joint.json",
    ],
  },
  {
    file: "receipt-sparse/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Full candidate columns", "Fewer columns are not a runtime speedup"],
  },
  {
    file: "receipt-sparse-proof/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "Eight attain it", "A cutoff is not a zero value",
      "receipt-sparse-proof/report.json", "receipt-sparse-proof/extension.json",
      "receipt-sparse-proof/priced.json",
    ],
  },
  {
    file: "receipt-gluing/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Raw product size, not constructed", "not a speedup ratio"],
  },
  {
    file: "receipt-gluing-proof/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "All four histories", "Direct coalition certificate",
      "receipt-gluing-proof/four.json", "receipt-gluing-proof/joint.json",
      "receipt-gluing-proof/report.json", "receipt-gluing-proof/eight.json",
      "receipt-gluing-proof/stress.json",
    ],
  },
  {
    file: "receipt-ternary/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "one common law", "A cutoff is not a zero value"],
  },
  {
    file: "receipt-ternary-proof/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "Weighted upper bound", "not evidence of privacy",
      "receipt-ternary-proof/proof.json", "receipt-ternary-proof/report.json",
      "receipt-ternary-proof/joint-offline.json",
    ],
  },
  {
    file: "receipt-online/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "equal receipt distributions", "not measured network"],
  },
  {
    file: "receipt-circulation/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "Mix both fairly", "observer does not get the seed",
      "receipt-circulation/proof.json", "receipt-circulation/comparison.json",
      "receipt-circulation/joint-proof.json",
    ],
  },
  {
    file: "receipt-history/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "All histories together", "independent optimizations"],
  },
  {
    file: "receipt-history-observers/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "zero upper-bound weight", "not a live-network measurement",
      "receipt-history-observers/proof.json", "receipt-history-observers/comparison.json",
      "receipt-history-observers/matrix.json",
    ],
  },
  {
    file: "receipt-coalition/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Both receivers together", "Not a result on a live service"],
  },
  {
    file: "receipt-tradeoff/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "Complete-only baseline", "not empirical privacy",
      "receipt-tradeoff/proof.json", "receipt-tradeoff/report.json",
    ],
  },
  {
    file: "mixed-slot-lab/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "The tape is fixed before the draw"],
  },
  {
    file: "mixed-slot-proof/index.html",
    markers: [
      "SYNTHETIC DEMO ONLY", "Independent upper bound", "Achievable lower bound",
      "mixed-slot-proof/asymmetric.json",
    ],
  },
  {
    file: "mixed-slot-results/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Tied iterative64", "not empirical rates"],
  },
  { file: "index.html", markers: ["AETP Evidence Lab", "aetp-evidence/"] },
  { file: "aetp-evidence/index.html", markers: ["SYNTHETIC DEMO ONLY", "not an empirical result"] },
  { file: "aetp-observatory/index.html", markers: ["SYNTHETIC DEMO ONLY", "Claim withheld"] },
  {
    file: "recovery-verifier/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "logical time", "Real protocol recovery is unverified"],
  },
  {
    file: "shared-slot-verifier/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "same public prefix", "worst-case success is 1/2"],
  },
  {
    file: "shared-slot-capacity/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Exact neighborhood", "Insufficient reachable capacity"],
  },
  {
    file: "shared-slot-strategy/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Checked causal policy", "not a measurement on a live protocol"],
  },
  {
    file: "shared-slot-results/index.html",
    markers: ["SYNTHETIC DEMO ONLY", "Least-worst-slack baseline", "not empirical success rates"],
  },
  {
    file: "quotient-trial/index.html",
    markers: ["QuotientTrial | Comparative Evaluation Lab", "NOT SCIENTIFIC RESULTS"],
  },
]);

export async function checkPublicRoutes(dist) {
  for (const { file, markers } of publicRoutes) {
    let html;
    try {
      html = await readFile(resolve(dist, file), "utf8");
    } catch (cause) {
      throw new Error(`Missing public Studio page: ${file}`, { cause });
    }
    for (const marker of markers) {
      if (!html.includes(marker)) {
        throw new Error(`Missing public Studio marker in ${file}: ${marker}`);
      }
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  await checkPublicRoutes(resolve("dist"));
  process.stdout.write(`Checked ${publicRoutes.length} public Studio routes.\n`);
}
