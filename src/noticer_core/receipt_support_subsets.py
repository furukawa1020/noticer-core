"""Bound and canonically enumerate all nonempty history subsets."""

from itertools import combinations

from noticer_core.receipt_limit_enumerate import ReceiptCutoff
from noticer_core.receipt_support_indices import checked_subset

MAX_SUBSETS = 255


def universe(size: int, budget: int = MAX_SUBSETS) -> tuple[tuple[int, ...], ...]:
    if type(size) is not int or not 1 <= size <= 8:
        raise ValueError("invalid history count")
    if type(budget) is not int or not 1 <= budget <= MAX_SUBSETS:
        raise ValueError("invalid subset budget")
    if (1 << size) - 1 > budget:
        raise ReceiptCutoff("subset audit exhausted")
    return tuple(row for k in range(1, size + 1) for row in combinations(range(size), k))


def order_key(indices: tuple[int, ...]) -> tuple[int, tuple[int, ...]]:
    return len(indices), indices


def antichain(size: int, rows: tuple[tuple[int, ...], ...]) -> tuple[frozenset[int], ...]:
    """Check canonical order, no duplicates and no proper subset relationship."""
    if type(rows) is not tuple or not rows or len(rows) > MAX_SUBSETS:
        raise ValueError("invalid subset collection")
    checked = tuple(checked_subset(size, row) for row in rows)
    if checked != tuple(sorted(set(checked), key=order_key)):
        raise ValueError("noncanonical subset collection")
    sets = tuple(map(frozenset, checked))
    if any(left <= right for i, left in enumerate(sets) for j, right in enumerate(sets) if i != j):
        raise ValueError("redundant comparable subsets")
    return sets
