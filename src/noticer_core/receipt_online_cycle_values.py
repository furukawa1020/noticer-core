"""Exact per-history delivery vector of each uniform cycle law."""

from fractions import Fraction

from noticer_core.receipt_online_cycles import Cycle, simple_cycles
from noticer_core.receipt_online_outcome import Edge

Utility = tuple[Fraction, Fraction]


def cycle_utility(cycle: Cycle) -> Utility:
    """No edge in the cycle gets more mass than another."""
    return (
        Fraction(sum(edge.successes[0] for edge in cycle), len(cycle)),
        Fraction(sum(edge.successes[1] for edge in cycle), len(cycle)),
    )


def cycle_frontier(edges: tuple[Edge, ...], limit: int) -> dict[Utility, Cycle]:
    """Store a single witness for each non-dominated attainable vector."""
    found: dict[Utility, Cycle] = {}
    for cycle in simple_cycles(edges, limit):
        found.setdefault(cycle_utility(cycle), cycle)
    return {
        key: cycle for key, cycle in sorted(found.items())
        if not any(
            key != other and key[0] <= other[0] and key[1] <= other[1] for other in found
        )
    }
