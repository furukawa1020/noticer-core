"""Enumerate all legal path tuples with a fixed deterministic work bound."""

from collections.abc import Iterator
from itertools import product

from noticer_core.receipt_limit_enumerate import ReceiptCutoff, enumerate_schedules
from noticer_core.receipt_tri_causality import Plans, joint_causal, prefix_lengths
from noticer_core.receipt_tri_contract import TripleGame

MAX_TUPLES = 50_000


def path_tuples(game: TripleGame, limit: int) -> Iterator[Plans]:
    """Keep complete, partial and silent schedules when causally compatible."""
    if type(limit) is not int or not 0 < limit <= MAX_TUPLES:
        raise ValueError("invalid enumeration budget")
    limits = prefix_lengths(game)
    rows = [tuple(enumerate_schedules(tape)) for tape in game.problem.worlds]
    for index, plans in enumerate(product(*rows)):
        if index >= limit:
            raise ReceiptCutoff("plan tuple budget exhausted")
        if joint_causal(game, plans, limits):
            yield plans
