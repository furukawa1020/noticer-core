"""Use a uniform, history-independent first choice for all blocker types."""

from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_support_first import local_plan
from noticer_core.receipt_support_shape import BlockerShape


def uniform_first(shape: BlockerShape, kinds: tuple[int, ...]) -> tuple[PlanLaw, ...]:
    mass = Fraction(1, shape.end)
    return tuple(
        tuple((local_plan(shape, blocked, first), mass) for first in range(shape.end))
        for blocked in kinds
    )
