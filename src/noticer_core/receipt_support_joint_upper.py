"""A common complete hidden trace cannot use two different slot-one blockers."""

from fractions import Fraction


def joint_upper(kinds: frozenset[int]) -> Fraction:
    if not kinds:
        raise ValueError("expected at least one blocker type")
    return Fraction(len(kinds) == 1)
