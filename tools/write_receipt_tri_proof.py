"""Produce the registered synthetic ternary certificate."""

import argparse
from pathlib import Path

from noticer_core.receipt_tri_bundle import export
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    game = ternary_gap()
    result = solve(game, VISIBLE)
    if result.proof is None:
        return 3
    args.file.parent.mkdir(parents=True, exist_ok=True)
    args.file.write_bytes(export(game, VISIBLE, result.proof))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
