"""Report Cartesian work bounds without depending on wall-clock timing."""

import json
from math import prod

from noticer_core.receipt_multi_contract import MultiProblem
from noticer_core.receipt_multi_fixture import VISIBLE, missing_one
from noticer_core.receipt_multi_solve import solve_multi


def budget_rows() -> list[dict[str, int | str]]:
    """Keep the same three-slot workloads while varying history count."""
    seed = missing_one(3)
    rows: list[dict[str, int | str]] = []
    for size in (3, 4, 6, 8):
        worlds = tuple(seed.worlds[i % 3] for i in range(size))
        game = MultiProblem(worlds, seed.recipients)
        limit = max(prod(1 + len(action.slots) for action in world.actions) for world in worlds)
        rows.append({
            "histories": size,
            "maximum_candidates_per_history": limit,
            "candidate_count_total": sum(
                prod(1 + len(action.slots) for action in world.actions) for world in worlds
            ),
            "just_below": solve_multi(game, VISIBLE, check_work=limit - 1).status,
            "at_bound": solve_multi(game, VISIBLE, check_work=limit).status,
        })
    return rows


if __name__ == "__main__":
    print(json.dumps(budget_rows(), sort_keys=True))
