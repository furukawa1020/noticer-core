"""Export the separately checked offline coalition relaxation."""

import argparse
from pathlib import Path

from noticer_core.receipt_multi_bundle import export_proof
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_tri_fixtures import JOINT, ternary_gap


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    game = ternary_gap().problem
    checked = solve_multi(game, JOINT)
    if checked.certificate is None:
        return 3
    args.file.parent.mkdir(parents=True, exist_ok=True)
    args.file.write_bytes(export_proof(game, JOINT, checked.certificate))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
