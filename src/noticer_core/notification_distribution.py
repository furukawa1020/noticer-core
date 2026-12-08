"""Compare exact finite distributions rather than paired record equality."""

from collections import Counter
from collections.abc import Hashable, Sequence
from fractions import Fraction


def tv(left: Sequence[Hashable], right: Sequence[Hashable]) -> Fraction:
    """Assign equal mass to each registered branch, including duplicates."""
    if not left or not right:
        raise ValueError("each world needs at least one branch")
    a, b = Counter(left), Counter(right)
    return sum((
        abs(Fraction(a[item], len(left)) - Fraction(b[item], len(right)))
        for item in a.keys() | b.keys()
    ), Fraction()) / 2
