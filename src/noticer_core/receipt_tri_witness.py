"""Extract concrete seed masses and a weighted trace potential."""

from dataclasses import dataclass
from fractions import Fraction

from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_tri_causality import Plans
from noticer_core.receipt_tri_edges import Hyperedge
from noticer_core.receipt_tri_lp import Program
from noticer_core.receipt_tri_simplex import TableauAnswer

Law = tuple[tuple[Plans, Fraction], ...]
Potential = tuple[tuple[Trace, Fraction], ...]


@dataclass(frozen=True)
class TripleProof:
    value: Fraction
    law: Law
    history_weights: tuple[Fraction, ...]
    potentials: tuple[Potential, Potential]


def extract(edges: tuple[Hyperedge, ...], lp: Program, answer: TableauAnswer) -> TripleProof:
    """Fill unused mass with common silence, then decode dual witnesses."""
    masses = [(edge.plans, mass)
              for edge, mass in zip(edges, answer.primary[1:], strict=True) if mass]
    shortage = 1 - sum(mass for _, mass in masses)
    if shortage:
        masses.append((((), (), ()), shortage))
    prices = answer.dual
    normalizer = sum(prices[:3])
    if normalizer < 1:
        raise ValueError("invalid probability multiplier")
    potentials = []
    index = 3
    for _ in (1, 2):
        entries = []
        for label in lp.labels:
            entries.append((label, (prices[index] - prices[index + 1]) / normalizer))
            index += 2
        potentials.append(tuple(entries))
    return TripleProof(answer.value, tuple(masses),
                       tuple(price / normalizer for price in prices[:3]),
                       (potentials[0], potentials[1]))
