"""Project a pair of causal plan paths to observed events and utility."""

from dataclasses import dataclass

from noticer_core.receipt_limit_observer import Observer
from noticer_core.receipt_limit_projection import Trace, project_receipts
from noticer_core.receipt_online_causality import PlanPair
from noticer_core.receipt_online_contract import OnlineGame


@dataclass(frozen=True)
class Edge:
    """One deterministic trajectory pair, connecting its two observed traces."""

    left: Trace
    right: Trace
    successes: tuple[bool, bool]
    plans: PlanPair


def make_edge(game: OnlineGame, observer: Observer, plans: PlanPair) -> Edge:
    """Construct one edge; legality of the pair is checked by the caller."""
    left, first = project_receipts(game.instance, 0, plans[0], observer)
    right, second = project_receipts(game.instance, 1, plans[1], observer)
    return Edge(left, right, (first, second), plans)
