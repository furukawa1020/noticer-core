"""Exact maximin via the upper envelope of weighted cycle utilities."""

from fractions import Fraction
from itertools import combinations

from noticer_core.receipt_online_cycle_values import Utility
from noticer_core.receipt_online_cycles import Cycle


def optimal_cycle_law(
    frontier: dict[Utility, Cycle],
) -> tuple[Fraction, Fraction, tuple[tuple[Cycle, Fraction], ...]]:
    """Return value, left history's upper weight, and at most two cycles."""
    if not frontier:
        raise ValueError("missing feasible circulation")
    slopes = {vector: vector[0] - vector[1] for vector in frontier}
    knots = {Fraction(), Fraction(1)}
    for a, b in combinations(frontier, 2):
        if slopes[a] != slopes[b]:
            crossing = (b[1] - a[1]) / (slopes[a] - slopes[b])
            if 0 <= crossing <= 1:
                knots.add(crossing)

    def score(vector: Utility, weight: Fraction) -> Fraction:
        return vector[1] + weight * slopes[vector]

    value, q = min((max(score(v, q) for v in frontier), q) for q in knots)
    tight = tuple(v for v in frontier if score(v, q) == value)
    for vector in tight:
        if min(vector) == value:
            return value, q, ((frontier[vector], Fraction(1)),)
    up = next(v for v in tight if slopes[v] > 0)
    down = next(v for v in tight if slopes[v] < 0)
    p = -slopes[down] / (slopes[up] - slopes[down])
    return value, q, ((frontier[up], p), (frontier[down], 1 - p))
