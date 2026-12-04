"""Separate budgets for sparse synthesis and independent verification."""

from dataclasses import dataclass

from noticer_core.receipt_limit_enumerate import MAX_STEPS
from noticer_core.receipt_tri_simplex import MAX_PIVOTS

MAX_ROUNDS = 96
MAX_BATCH = 4


@dataclass(frozen=True)
class Limits:
    work: int = MAX_STEPS
    check: int = MAX_STEPS
    pivots: int = MAX_PIVOTS
    rounds: int = MAX_ROUNDS
    batch: int = 1

    def __post_init__(self) -> None:
        for bound, cap in (
            (self.work, MAX_STEPS), (self.check, MAX_STEPS), (self.pivots, MAX_PIVOTS),
            (self.rounds, MAX_ROUNDS), (self.batch, MAX_BATCH),
        ):
            if type(bound) is not int or not 0 < bound <= cap:
                raise ValueError("invalid sparse solver budget")
