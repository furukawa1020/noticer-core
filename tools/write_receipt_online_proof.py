"""Export the synthetic trace-swap proof."""

import argparse
from pathlib import Path

from noticer_core.receipt_online_bundle import export_proof
from noticer_core.receipt_online_fixtures import JOINT, SINGLE, swapped_traces
from noticer_core.receipt_online_solve import solve_online


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--joint", action="store_true", help="export the coalition upper bound")
    args = parser.parse_args()
    game = swapped_traces()
    observer = JOINT if args.joint else SINGLE
    result = solve_online(game, observer)
    if result.certificate is None:
        return 3
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(export_proof(game, observer, result.certificate))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
