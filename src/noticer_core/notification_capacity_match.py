"""Reserve slots by reassigning already allocated public opportunities."""

from noticer_core.notification_capacity import Assignment, Reservation, validate_reservations
from noticer_core.notification_contract import Receiver


def matching(rows: tuple[Reservation, ...]) -> Assignment:
    validate_reservations(rows)
    options = {row.receiver: row.slots for row in rows}
    owner: dict[int, Receiver] = {}

    def place(receiver: Receiver, visited: set[int]) -> bool:
        for slot in options[receiver]:
            if slot not in visited:
                visited.add(slot)
                if slot not in owner or place(owner[slot], visited):
                    owner[slot] = receiver
                    return True
        return False

    for receiver in sorted(options):
        place(receiver, set())
    return tuple((owner[slot], slot) for slot in sorted(owner))
