"""Capacity-pruned enumeration of all deterministic causal path pairs."""

from collections.abc import Iterator
from itertools import product

from noticer_core.receipt_limit_enumerate import ReceiptCutoff, enumerate_schedules
from noticer_core.receipt_online_causality import PlanPair, is_causal
from noticer_core.receipt_online_contract import OnlineGame

MAX_PAIRS = 8_192


def causal_pairs(game: OnlineGame, *, limit: int) -> Iterator[PlanPair]:
    """Reject unavailable actions, excess capacity, and anticipatory choices."""
    if type(limit) is not int or not 0 < limit <= MAX_PAIRS:
        raise ValueError("invalid pair budget")
    sources = [tuple(enumerate_schedules(world)) for world in game.instance.worlds]
    for index, plans in enumerate(product(*sources)):
        if index >= limit:
            raise ReceiptCutoff("causal pair budget exhausted")
        if is_causal(game, plans):
            yield plans
