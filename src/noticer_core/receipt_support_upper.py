"""Structural upper bounds on the validated finite blocker shape."""

from fractions import Fraction


def first_choice_upper(n: int, kinds: frozenset[int]) -> Fraction:
    """All n distinct complete classes lose on different disjoint first choices.

    Slot zero has unit capacity and all hidden sends must fit before the final
    slot. Silence cannot complete. Averaging per-kind upper bounds gives 1-1/n.
    """
    if type(n) is not int or n not in (3, 4) or not kinds or not kinds <= set(range(n)):
        raise ValueError("invalid blocker set")
    return Fraction(n - 1, n) if len(kinds) == n else Fraction(1)
