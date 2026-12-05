"""Construct tight lower witnesses when hidden action receipts are visible."""

from fractions import Fraction

from noticer_core.receipt_limit_distribution import PlanLaw
from noticer_core.receipt_support_omission import complete_without
from noticer_core.receipt_support_shape import BlockerShape


def joint_laws(shape: BlockerShape, kinds: tuple[int, ...]) -> tuple[PlanLaw, ...]:
    if not kinds:
        raise ValueError("expected histories")
    if len(set(kinds)) == 1:
        first = (kinds[0] + 1) % shape.end
        return complete_without(shape, kinds, first)
    return ((((), Fraction(1)),),) * len(kinds)
