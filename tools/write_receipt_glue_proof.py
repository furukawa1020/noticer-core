"""Generate a registered synthetic local-plan certificate."""

import argparse
from pathlib import Path

from noticer_core.receipt_glue_bundle import dump
from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_tri_fixtures import JOINT, ternary_gap


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    parser.add_argument("--joint", action="store_true")
    args = parser.parse_args()
    game = GlueGame(ternary_gap().problem, JOINT) if args.joint else same_receipt(4)
    result = solve(game)
    if result.proof is None:
        return 3
    args.file.parent.mkdir(parents=True, exist_ok=True)
    args.file.write_bytes(dump(game, result.proof))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
