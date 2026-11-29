"""Exhaust all distinct nonempty three-slot incidence triples."""

from fractions import Fraction
from itertools import combinations
from typing import Any

from noticer_core.receipt_multi_fixture import VISIBLE, incidence_game
from noticer_core.receipt_multi_solve import solve_multi
from noticer_core.receipt_multi_subsets import subset_values


def compare_grid() -> dict[str, Any]:
    """Keep all cases, including those where pairwise and full values agree."""
    totals = {"cases": 0, "overestimates": 0, "ties": 0, "all_pairs_one_but_full_lower": 0}
    histogram: dict[str, int] = {}
    max_gap = Fraction()
    for rows in combinations(range(1, 8), 3):
        game = incidence_game(3, rows)
        full = solve_multi(game, VISIBLE)
        if full.certificate is None:
            raise RuntimeError("grid evaluation is incomplete")
        value = full.certificate.value
        pair_min = min(subset_values(game, VISIBLE, 2).values())
        if pair_min < value:
            raise RuntimeError("proper subset constraints cannot reduce utility")
        totals["cases"] += 1
        totals["overestimates" if pair_min > value else "ties"] += 1
        totals["all_pairs_one_but_full_lower"] += pair_min == 1 and value < 1
        max_gap = max(max_gap, pair_min - value)
        histogram[str(value)] = histogram.get(str(value), 0) + 1
    return {**totals, "full_value_histogram": histogram, "max_gap": str(max_gap)}
