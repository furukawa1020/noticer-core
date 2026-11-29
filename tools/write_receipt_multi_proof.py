"""Generate one independently checkable synthetic multihistory artifact."""

import argparse
from pathlib import Path

from noticer_core.receipt_multi_bundle import export_proof
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    game = missing_one()
    result = solve_multi(game, VISIBLE)
    if result.certificate is None:
        return 3
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(export_proof(game, VISIBLE, result.certificate))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
