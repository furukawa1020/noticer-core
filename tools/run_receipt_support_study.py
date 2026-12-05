"""Write the comparison and both registered reusable evidence files."""

import argparse
import json
from pathlib import Path

from noticer_core.receipt_support_bundle import dump_support
from noticer_core.receipt_support_matrix import comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report, proofs = comparison()
    outputs = {
        "report.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        **{f"{view}.json": dump_support("eight-3", view, False, proof)
           for view, proof in proofs.items()},
    }
    args.output.mkdir(parents=True, exist_ok=True)
    for name, evidence in outputs.items():
        (args.output / name).write_bytes(evidence)


if __name__ == "__main__":
    main()
