"""Greedy baselines use exactly the same publicly announced eligibility."""

from noticer_core.notification_capacity import Assignment, Reservation, validate_reservations


def greedy(rows: tuple[Reservation, ...], *, scarcity: bool = False) -> Assignment:
    validate_reservations(rows)
    ordered = sorted(rows, key=lambda row: (
        len(row.slots) if scarcity else 0, row.deadline, row.receiver,
    ))
    assigned = []
    remaining = {s for row in rows for s in row.slots}
    for row in ordered:
        slot = next((s for s in row.slots if s in remaining), None)
        if slot is not None:
            remaining.remove(slot)
            assigned.append((row.receiver, slot))
    return tuple(sorted(assigned, key=lambda pair: pair[1]))
