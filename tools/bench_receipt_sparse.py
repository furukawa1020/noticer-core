"""Measure wall time on one fixed fixture; do not benchmark cutoff cases."""

import argparse
import json
import platform
from statistics import median
from time import perf_counter
from typing import Any

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_sparse_limits import Limits
from noticer_core.receipt_sparse_solve import solve_sparse
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap


def compare_times(runs: int) -> dict[str, Any]:
    """Alternate execution order and report every timed observation."""
    if type(runs) is not int or not 1 <= runs <= 20:
        raise ValueError("expected one to twenty measurement rounds")
    game = GlueGame(ternary_gap().problem, VISIBLE)
    methods = {
        "all_columns": lambda: solve(game),
        "column_generation": lambda: solve_sparse(game, Limits(batch=2)),
    }
    raw: dict[str, list[float]] = {key: [] for key in methods}
    results = set()
    for i in range(runs + 1):
        order = tuple(methods) if i % 2 == 0 else tuple(reversed(methods))
        for key in order:
            start = perf_counter()
            result = methods[key]()
            elapsed = perf_counter() - start
            if result.status != "verified" or result.proof is None:
                raise RuntimeError("timed fixture did not verify")
            results.add(str(result.proof.value))
            if i:
                raw[key].append(elapsed)
    if len(results) != 1:
        raise RuntimeError("timed methods disagree")
    return {
        "fixture": "k28-ternary-gap-visible",
        "synthetic": True,
        "python": platform.python_version(),
        "host": f"{platform.system()}-{platform.machine()}",
        "runs": runs,
        "verified_value": results.pop(),
        "seconds": raw,
        "median_seconds": {key: median(vals) for key, vals in raw.items()},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=9)
    print(json.dumps(compare_times(parser.parse_args().runs), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
