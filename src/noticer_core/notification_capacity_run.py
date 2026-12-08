"""Execute capacity-checked reservations at separate loopback HTTP recipients."""

from contextlib import ExitStack
from pathlib import Path

from noticer_core.notification_capacity import Assignment, Reservation, check_assignment
from noticer_core.notification_receiver import receiver
from noticer_core.notification_run import CONFIRMED, Lane, exchange
from noticer_core.notification_store import delivered_at


def run_reserved(
    rows: tuple[Reservation, ...], assigned: Assignment, directory: Path,
) -> tuple[Lane, ...]:
    """Execute only booked slots; caller cannot claim a world from a plan alone."""
    if not check_assignment(rows, assigned):
        raise ValueError("invalid public reservation assignment")
    directory.mkdir(parents=True, exist_ok=False)
    with ExitStack() as stack:
        states = {row.receiver: stack.enter_context(
            receiver(directory / f"{row.receiver}.sqlite", {}),
        ) for row in rows}
        totals = {row.receiver: 0 for row in rows}
        for name, slot in sorted(assigned, key=lambda pair: pair[1]):
            state = states[name]
            state.slot = slot
            status, amount = exchange(state.port)
            if status not in CONFIRMED:
                raise RuntimeError("a reserved healthy slot failed")
            totals[name] += amount
        return tuple(Lane(
            name, tuple(state.observed), delivered_at(directory / f"{name}.sqlite"), totals[name],
        ) for name, state in states.items())
