"""Report reproducible minimum work cutoffs instead of wall-clock timing."""

import json
from collections.abc import Callable

from noticer_core.receipt_online_cycles import MAX_CYCLE_WORK
from noticer_core.receipt_online_fixtures import SINGLE, swapped_traces, unseen_future
from noticer_core.receipt_online_pairs import MAX_PAIRS
from noticer_core.receipt_online_solve import solve_online


def threshold(check: Callable[[int], bool], cap: int) -> int:
    """Find the smallest successful deterministic budget."""
    low, high = 1, cap
    if not check(high):
        raise ValueError("declared upper budget is insufficient")
    while low < high:
        mid = (low + high) // 2
        if check(mid):
            high = mid
        else:
            low = mid + 1
    return low


def report() -> dict[str, dict[str, int]]:
    """Compare search and verification work on the two registered fixtures."""
    results = {}
    for name, game in (("foresight", unseen_future()), ("trace_swap", swapped_traces())):
        results[name] = {}
        for stage, cap in (("pairs", MAX_PAIRS), ("cycles", MAX_CYCLE_WORK), ("check", MAX_PAIRS)):
            def enough(bound: int, case=game, limit_name=stage) -> bool:
                return solve_online(case, SINGLE, **{limit_name: bound}).status == "verified"

            results[name][stage] = threshold(enough, cap)
    return results


if __name__ == "__main__":
    print(json.dumps(report(), sort_keys=True))
