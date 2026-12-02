"""Measure a small registered fixture; do not extrapolate from product counts."""

import argparse
import json
import platform
from statistics import median
from time import perf_counter

from noticer_core.receipt_glue_contract import GlueGame
from noticer_core.receipt_glue_counts import counts
from noticer_core.receipt_glue_family import same_receipt
from noticer_core.receipt_glue_solve import solve
from noticer_core.receipt_tri_fixtures import VISIBLE, ternary_gap
from noticer_core.receipt_tri_solve import solve as tuple_solve


def benchmark(rounds: int) -> dict:
    """Alternate relative solver order and verify every measured outcome."""
    example = ternary_gap()
    local = GlueGame(example.problem, VISIBLE)
    candidates = {
        "local_k28": lambda: solve(local),
        "tuple_k28": lambda: tuple_solve(example, VISIBLE),
        "local_four": lambda: solve(same_receipt(4)),
    }
    warmups = [run() for run in candidates.values()]
    if any(x.status != "verified" for x in warmups):
        raise RuntimeError("benchmark warmup did not verify")
    samples: dict[str, list[float]] = {key: [] for key in candidates}
    ordering = tuple(candidates)
    for rep in range(rounds):
        for name in ordering if rep % 2 == 0 else ordering[::-1]:
            start = perf_counter()
            answer = candidates[name]()
            elapsed = perf_counter() - start
            if answer.status != "verified":
                raise RuntimeError("unverified benchmark run")
            samples[name].append(round(elapsed * 1000, 3))
    return {
        "scope": "one_local_host_synthetic_wall_time",
        "platform": platform.system(), "machine": platform.machine(),
        "python": platform.python_version(), "rounds": rounds,
        "samples_ms": samples,
        "median_ms": {key: median(values) for key, values in samples.items()},
        "counts": {"k28": counts(local), "four": counts(same_receipt(4))},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, default=5)
    args = parser.parse_args()
    if not 1 <= args.rounds <= 30:
        parser.error("round count must be between 1 and 30")
    print(json.dumps(benchmark(args.rounds), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
