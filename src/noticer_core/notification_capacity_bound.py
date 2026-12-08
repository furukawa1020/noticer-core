"""Independently witness why a partial reserved schedule cannot be improved."""

from dataclasses import dataclass
from itertools import combinations

from noticer_core.notification_capacity import (
    Assignment,
    Reservation,
    check_assignment,
    validate_reservations,
)
from noticer_core.notification_contract import Receiver


@dataclass(frozen=True)
class CapacityBound:
    receivers: tuple[Receiver, ...]
    union: tuple[int, ...]


def bound(rows: tuple[Reservation, ...]) -> CapacityBound:
    validate_reservations(rows)
    best = CapacityBound((), ())
    for count in range(1, len(rows) + 1):
        for group in combinations(rows, count):
            choices = tuple(sorted({s for row in group for s in row.slots}))
            if count - len(choices) > len(best.receivers) - len(best.union):
                best = CapacityBound(tuple(row.receiver for row in group), choices)
    return best


def verify(rows: tuple[Reservation, ...], assigned: Assignment, upper: CapacityBound) -> bool:
    """An exact lower and an independently checkable neighborhood upper must meet."""
    if not check_assignment(rows, assigned) or type(upper) is not CapacityBound:
        return False
    if type(upper.receivers) is not tuple or len(set(upper.receivers)) != len(upper.receivers):
        return False
    selected = [r for r in rows if r.receiver in upper.receivers]
    if len(selected) != len(upper.receivers):
        return False
    union = tuple(sorted({s for row in selected for s in row.slots}))
    return (
        type(upper.union) is tuple and all(type(s) is int for s in upper.union)
        and upper.union == union
        and len(assigned) == len(rows) - len(selected) + len(union)
    )
