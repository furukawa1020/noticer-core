"""Write a deterministic bounded comparison and optional exact certificate."""

import argparse
import json
from pathlib import Path

from noticer_core.receipt_sparse_report import study


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--proof", type=Path)
    parser.add_argument("--priced-proof", type=Path)
    parser.add_argument("--grid", action="store_true")
    args = parser.parse_args()
    paths = [p.resolve() for p in (args.report, args.proof, args.priced_proof) if p is not None]
    if len(set(paths)) != len(paths):
        parser.error("all report and certificate paths must differ")
    report, proof, priced = study(grid=args.grid)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    for path, certificate in ((args.proof, proof), (args.priced_proof, priced)):
        if path is not None:
            if certificate is None:
                return 3
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(certificate)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
