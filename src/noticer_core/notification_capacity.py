"""Public release reservations for a single shared send slot."""

from dataclasses import dataclass

from noticer_core.notification_contract import DEADLINE, OPEN_SLOT, RECEIVERS, Receiver

Assignment = tuple[tuple[Receiver, int], ...]


@dataclass(frozen=True)
class Reservation:
    receiver: Receiver
    deadline: int
    slots: tuple[int, ...]

    def __post_init__(self) -> None:
        if (
            self.receiver not in RECEIVERS or type(self.deadline) is not int
            or not OPEN_SLOT <= self.deadline <= DEADLINE or type(self.slots) is not tuple
            or not self.slots
            or any(type(s) is not int or not OPEN_SLOT <= s <= self.deadline for s in self.slots)
            or self.slots != tuple(sorted(set(self.slots)))
        ):
            raise ValueError("invalid public reservation")


def validate_reservations(rows: tuple[Reservation, ...]) -> None:
    if (
        type(rows) is not tuple or not rows or len(rows) > len(RECEIVERS)
        or any(type(row) is not Reservation for row in rows)
        or len({row.receiver for row in rows}) != len(rows)
    ):
        raise ValueError("reservations must name distinct local receivers")


def check_assignment(rows: tuple[Reservation, ...], assigned: Assignment) -> bool:
    validate_reservations(rows)
    by_receiver = {row.receiver: row.slots for row in rows}
    if type(assigned) is not tuple:
        return False
    names = set()
    slots = set()
    for pair in assigned:
        if type(pair) is not tuple or len(pair) != 2:
            return False
        receiver, slot = pair
        if (
            type(receiver) is not str or receiver not in by_receiver or receiver in names
            or type(slot) is not int or slot not in by_receiver[receiver] or slot in slots
        ):
            return False
        names.add(receiver)
        slots.add(slot)
    return True
