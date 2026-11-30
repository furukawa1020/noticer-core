"""Replay the achieving probabilities without referring to cycles."""

from fractions import Fraction

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace
from noticer_core.receipt_online_causality import PlanPair, is_causal
from noticer_core.receipt_online_contract import OnlineGame
from noticer_core.receipt_online_outcome import make_edge
from noticer_core.slot_mix_probability import is_distribution

PairLaw = tuple[tuple[PlanPair, Fraction], ...]


def attained(
    game: OnlineGame, observer: Observer, law: PairLaw, *, seedwise: bool
) -> Fraction:
    """Check conservation of observed probability mass and absence of foresight."""
    if not is_distribution(tuple(weight for _, weight in law), len(law)):
        raise ValueError("invalid random policy law")
    balance: dict[Trace, Fraction] = {}
    left = right = Fraction()
    for plans, mass in law:
        if not is_causal(game, plans):
            raise ValueError("policy uses an unavailable decision")
        edge = make_edge(game, observer, plans)
        if seedwise and edge.left != edge.right and mass:
            raise ValueError("seedwise edge is not a self-loop")
        balance[edge.left] = balance.get(edge.left, Fraction()) + mass
        balance[edge.right] = balance.get(edge.right, Fraction()) - mass
        left += mass * edge.successes[0]
        right += mass * edge.successes[1]
    if any(balance.values()):
        raise ValueError("different observed trace distributions")
    return min(left, right)
