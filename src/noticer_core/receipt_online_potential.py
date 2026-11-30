"""Construct a telescoping upper witness for any balanced receipt circulation."""

from fractions import Fraction

from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_online_outcome import Edge

Potential = tuple[tuple[Trace, Fraction], ...]


def potentials(edges: tuple[Edge, ...], q: Fraction, value: Fraction) -> Potential:
    """Longest paths in the adjusted graph, rejecting a positive cycle."""
    labels = {v: Fraction() for edge in edges for v in (edge.left, edge.right)}
    for _ in range(len(labels)):
        changed = False
        for edge in edges:
            reward = q * edge.successes[0] + (1 - q) * edge.successes[1]
            needed = labels[edge.left] + reward - value
            if needed > labels[edge.right]:
                labels[edge.right] = needed
                changed = True
        if not changed:
            return tuple(sorted(labels.items()))
    raise ValueError("positive adjusted cycle prevents an upper witness")
