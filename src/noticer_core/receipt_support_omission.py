"""Construct perfect delivery when a blocker type is absent."""

from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_support_first import local_plan
from noticer_core.receipt_support_shape import BlockerShape


def complete_without(
    shape: BlockerShape, kinds: tuple[int, ...], absent: int,
) -> tuple[PlanLaw, ...]:
    if not kinds or absent in kinds:
        raise ValueError("the common first choice must be absent as a blocker")
    return tuple(((local_plan(shape, kind, absent), Fraction(1)),) for kind in kinds)
